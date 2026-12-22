package object

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"slices"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// newMaps implements [Collection.NewMaps]; opts are given to the VMs of the
// programs that program arrays hold.
//
// The second result holds, by map index, what went wrong with each map: its
// creation, or the programs of its slots.
func (c *Collection) newMaps(opts []ebpf.Option) ([]maps.Map, []error) {
	ms := make([]maps.Map, len(c.Maps))
	errs := make([]error, len(c.Maps))
	shared := make([]bool, len(c.Maps))
	for i, spec := range c.Maps {
		m, ok, err := c.sharedMap(spec)
		if !ok {
			m, err = newMap(spec, c.cpus, c.BTF)
		}
		shared[i] = ok
		if err != nil {
			errs[i] = fmt.Errorf("map %q: %w", spec.Name, err)
			continue
		}
		ms[i] = m
	}
	for i, spec := range c.Maps {
		if shared[i] {
			continue // its entries are those of the collection that made it
		}
		if err := fillSlots(spec, ms[i], ms); err != nil {
			errs[i] = errors.Join(errs[i], fmt.Errorf("map %q: %w", spec.Name, err))
		}
	}
	vms := map[string]*ebpf.VM{}
	for i, spec := range c.Maps {
		pa, ok := ms[i].(*maps.ProgArray)
		if !ok || shared[i] {
			continue
		}
		for _, sl := range spec.Slots {
			if sl.Program == "" {
				continue
			}
			vm, ok := vms[sl.Program]
			if !ok {
				var err error
				if vm, err = c.slotVM(sl.Program, ms, opts); err != nil {
					errs[i] = errors.Join(errs[i], fmt.Errorf("map %q slot %d: %w", spec.Name, sl.Index, err))
				}
				vms[sl.Program] = vm
			}
			if vm == nil {
				continue
			}
			if err := pa.Set(sl.Index, vm); err != nil {
				errs[i] = errors.Join(errs[i], fmt.Errorf("map %q slot %d: %w", spec.Name, sl.Index, err))
			}
		}
	}
	return ms, errs
}

// slotVM makes the VM of the program a program array slot names.
func (c *Collection) slotVM(name string, ms []maps.Map, opts []ebpf.Option) (*ebpf.VM, error) {
	p := c.Program(name)
	if p == nil || p.Instructions == nil {
		if p != nil {
			return nil, fmt.Errorf("program %q cannot run: %w", name, p.Err)
		}
		return nil, fmt.Errorf("no program %q", name)
	}
	return ebpf.New(p.Instructions, append(c.options(p, ms), opts...)...)
}

// mapsSpec converts the definition of a map to the spec of ebpf/maps. The
// template of a map of maps becomes the Inner spec; the maps of the slots
// are added by the caller.
func mapsSpec(spec *MapSpec, cpus int) (maps.Spec, error) {
	entries := spec.MaxEntries
	if spec.Type == maps.TypePerfEventArray && entries == 0 {
		// libbpf sizes a perf event array that has no size by the CPU count.
		entries = uint32(cpus)
	}
	out := maps.Spec{
		Type:       spec.Type,
		KeySize:    spec.KeySize,
		ValueSize:  spec.ValueSize,
		MaxEntries: entries,
		Flags:      spec.Flags,
		MapExtra:   spec.MapExtra,
		CPUs:       cpus,
	}
	switch spec.Type {
	case maps.TypeArrayOfMaps, maps.TypeHashOfMaps:
		if spec.Inner == nil {
			return out, fmt.Errorf("%w: map of maps %q has no inner map template", ErrUnsupportedMap, spec.Name)
		}
		in, err := mapsSpec(spec.Inner, cpus)
		if err != nil {
			return out, err
		}
		out.ValueSize = 4
		out.Inner = &in
	}
	return out, nil
}

// fillSlots puts the inner maps of the slots into the map of maps made for
// spec. ms holds the maps by index, so an inner map is the very map that
// programs reach through its own index.
func fillSlots(spec *MapSpec, outer maps.Map, ms []maps.Map) error {
	mm, ok := outer.(*maps.MapOfMaps)
	if !ok {
		return nil
	}
	var errs []error
	for _, sl := range spec.Slots {
		if sl.Map < 0 || sl.Map >= len(ms) || ms[sl.Map] == nil {
			errs = append(errs, fmt.Errorf("slot %d: inner map %d was not created", sl.Index, sl.Map))
			continue
		}
		key := make([]byte, mm.KeySize())
		binary.LittleEndian.PutUint32(key, sl.Index)
		if err := mm.Set(key, ms[sl.Map]); err != nil {
			errs = append(errs, fmt.Errorf("slot %d: %w", sl.Index, err))
		}
	}
	return errors.Join(errs...)
}

// newMap creates the map of spec, without the entries of its slots. b is the
// BTF of the object, which tells where the value holds a struct
// bpf_spin_lock or a struct bpf_timer; it may be nil.
func newMap(spec *MapSpec, cpus int, b *btf.Spec) (maps.Map, error) {
	if spec.Err != nil {
		return nil, spec.Err
	}
	switch spec.Type {
	case maps.TypeInsnArray:
		return maps.NewInsnArray(spec.JumpTable...), nil
	}
	if cpus <= 0 {
		cpus = runtime.NumCPU()
	}
	ms, err := mapsSpec(spec, cpus)
	if err != nil {
		return nil, err
	}
	if b != nil && spec.Value != 0 {
		off, ok, err := spinLockOffset(b, spec.Value)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUnsupportedMap, err)
		}
		ms.HasSpinLock, ms.SpinLockOff = ok, off
		off, ok, err = timerOffset(b, spec.Value)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUnsupportedMap, err)
		}
		ms.HasTimer, ms.TimerOff = ok, off
		if ms.Kptrs, err = kptrFields(b, spec.Value); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUnsupportedMap, err)
		}
	}
	m, err := maps.New(ms)
	if err != nil {
		if errors.Is(err, maps.ErrUnsupportedType) || errors.Is(err, maps.ErrInvalidSpec) || errors.Is(err, maps.ErrNotSupported) {
			return nil, fmt.Errorf("%w: %w", ErrUnsupportedMap, err)
		}
		return nil, err
	}
	if spec.Internal {
		if a, ok := m.(*maps.Array); ok {
			if err := a.Update(make([]byte, 4), spec.Init, maps.UpdateAny); err != nil {
				return nil, fmt.Errorf("initial value: %w", err)
			}
			if spec.ReadOnly && spec.Flags&maps.FlagRdonlyProg != 0 {
				if err := a.Freeze(); err != nil {
					return nil, fmt.Errorf("freezing: %w", err)
				}
			}
		}
	}
	return m, nil
}

const (
	// spinLockName is the name of the struct that marks a lock.
	spinLockName = "bpf_spin_lock"

	// timerName is the name of the struct that marks a timer; it is 16
	// bytes.
	timerName = "bpf_timer"
)

// maxSpinLockDepth bounds the nesting of structs that spinLockOffset
// follows.
const maxSpinLockDepth = 8

// spinLockOffset finds the struct bpf_spin_lock in the BTF type of a map
// value: a struct named bpf_spin_lock of 4 bytes, which is a member of the
// value, or of a struct member of it, at any depth. The kernel finds the
// members of the value and, from Linux 6.x, those of nested structs; older
// kernels refuse a lock in a nested struct when the map is created, which
// this does not model. The value of a global data map is a DATASEC, whose
// variables of that type count. A lock inside an array or a union is not
// found. More than one lock is an error, as the kernel refuses it (E2BIG).
// It returns the byte offset of the lock.
func spinLockOffset(b *btf.Spec, value uint32) (off uint32, ok bool, err error) {
	return specialOffset(b, value, spinLockName, 4)
}

// timerOffset finds the struct bpf_timer in the BTF type of a map value, the
// way spinLockOffset finds a lock: a struct named bpf_timer of 16 bytes.
func timerOffset(b *btf.Spec, value uint32) (off uint32, ok bool, err error) {
	return specialOffset(b, value, timerName, 16)
}

// specialOffset finds the struct called name of size bytes in a map value.
func specialOffset(b *btf.Spec, value uint32, name string, size uint32) (off uint32, ok bool, err error) {
	var offs []uint32
	walkValue(b, value, func(t *btf.Type, base uint32) bool {
		if t.Kind == btf.KindStruct && t.Name == name && t.Size == size {
			offs = append(offs, base)
			return true
		}
		return false
	})
	switch len(offs) {
	case 0:
		return 0, false, nil
	case 1:
		return offs[0], true, nil
	}
	return 0, false, fmt.Errorf("the value has %d struct %s members, at most one is allowed", len(offs), name)
}

// walkValue visits the members of a map value in BTF order. fn is called for
// the type of each variable of a DATASEC and each member of a struct, at its
// absolute byte offset, with the typedefs and qualifiers stripped; fn returns
// true when it has taken the member and the walk must not look inside it.
// The walk goes into struct members, at any depth up to maxSpinLockDepth, and
// the variables of a DATASEC; it skips bitfields, unions and arrays. The
// value itself is visited too, at offset 0.
func walkValue(b *btf.Spec, value uint32, fn func(t *btf.Type, base uint32) bool) {
	var walk func(id, base uint32, depth int)
	walk = func(id, base uint32, depth int) {
		t := stripModifiers(b, id)
		if t == nil || depth > maxSpinLockDepth {
			return
		}
		if fn(t, base) {
			return
		}
		switch t.Kind {
		case btf.KindDatasec:
			for _, sec := range t.Secs {
				if v := stripModifiers(b, sec.Type); v != nil && v.Kind == btf.KindVar {
					walk(v.Ref, base+sec.Offset, depth+1)
				}
			}
		case btf.KindStruct:
			for _, m := range t.Members {
				if m.BitfieldSize == 0 && m.Offset%8 == 0 {
					walk(m.Type, base+m.Offset/8, depth+1)
				}
			}
		}
	}
	walk(value, 0, 0)
}

// kptrFields finds the kptr slots in the BTF type of a map value: pointer
// members, found the way the spin lock is, whose pointee carries one of the
// type tags "kptr", "kptr_ref", "kptr_untrusted" or "percpu_kptr". Clang
// writes __kptr and the like as PTR, TYPE_TAG, pointee, with const or
// volatile in between at times; the tags are read before the qualifiers are
// stripped, because stripping them loses the tag. A pointer whose tags are
// none of these is a plain pointer and is skipped. The tag is the raw tag;
// [maps.KptrField.Kind] tells what it means in a release. The fields are
// sorted by offset.
//
// A kptr tag on a pointee that is not a named struct or union (an integer, a
// forward declaration), and a pointer with two kptr tags, are skipped, so
// the member is a plain pointer. Observed on Linux 6.1 to 7.3: the kernel
// creates the map with a kptr tag on a pointer to a u64 and does not refuse
// it; whether it treats the member as a kptr is not known, and the
// interpreter never stores a reference in a slot it has no field for.
func kptrFields(b *btf.Spec, value uint32) ([]maps.KptrField, error) {
	var out []maps.KptrField
	walkValue(b, value, func(t *btf.Type, base uint32) bool {
		if t.Kind != btf.KindPtr {
			return false
		}
		tag, pointee := kptrTag(b, t.Ref)
		if tag == "" {
			return true
		}
		out = append(out, maps.KptrField{Offset: base, Tag: tag, Type: pointee.ID, BTF: b, Name: pointee.Name})
		return true
	})
	slices.SortFunc(out, func(x, y maps.KptrField) int { return cmp.Compare(x.Offset, y.Offset) })
	return out, nil
}

// kptrTags are the type tags that mark a kptr.
var kptrTags = []string{maps.TagKptr, maps.TagKptrRef, maps.TagKptrUntrusted, maps.TagPercpuKptr}

// kptrTag reads the chain of qualifiers and type tags in front of the
// pointee of a pointer, starting at id. It returns the kptr tag and the
// pointee type with the qualifiers and tags stripped, or an empty tag when
// the pointer is not a kptr: no kptr tag, two of them, or a pointee that is
// not a named struct or union.
func kptrTag(b *btf.Spec, id uint32) (tag string, pointee *btf.Type) {
	for range maxSpinLockDepth * 4 {
		if int(id) >= len(b.Types) {
			return "", nil
		}
		t := &b.Types[id]
		switch t.Kind {
		case btf.KindConst, btf.KindVolatile, btf.KindRestrict:
		case btf.KindTypeTag:
			if slices.Contains(kptrTags, t.Name) {
				if tag != "" {
					return "", nil
				}
				tag = t.Name
			}
		case btf.KindTypedef:
			if tag == "" {
				return "", nil
			}
		case btf.KindStruct, btf.KindUnion:
			if tag == "" || t.Name == "" {
				return "", nil
			}
			return tag, t
		default:
			return "", nil
		}
		id = t.Ref
	}
	return "", nil
}

// stripModifiers follows typedefs and const, volatile, restrict and type
// tags to the type underneath. It returns nil for a bad reference.
func stripModifiers(b *btf.Spec, id uint32) *btf.Type {
	for range maxSpinLockDepth * 4 {
		if int(id) >= len(b.Types) {
			return nil
		}
		t := &b.Types[id]
		switch t.Kind {
		case btf.KindTypedef, btf.KindConst, btf.KindVolatile, btf.KindRestrict, btf.KindTypeTag:
			id = t.Ref
		default:
			return t
		}
	}
	return nil
}
