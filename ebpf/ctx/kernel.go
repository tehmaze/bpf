package ctx

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/tehmaze/bpf/ebpf/btf"
)

// KernelBase is the address of the first object that a [Kernel] allocates. It
// lies in the range where an x86-64 Linux kernel keeps its direct map, and
// above the 272<<32 that the interpreter reserves for its own regions, so
// loads through it reach [Env.Kernel].
const KernelBase uint64 = 0xffff888000000000

// percpuSection is the name of the DATASEC that holds per-CPU variables.
const percpuSection = ".data..percpu"

// Errors returned by the [Kernel] and its [Object]s. They are wrapped with
// the path or name that failed; test for them with errors.Is.
var (
	// ErrNoType reports a BTF type or variable that the spec does not hold.
	ErrNoType = errors.New("ctx: no such type")

	// ErrNoMember reports a path that names a member the type does not
	// have, or an index beyond the end of an array.
	ErrNoMember = errors.New("ctx: no such member")

	// ErrBadType reports an operation on a member of the wrong kind, such as
	// SetPtr on an integer or Set on a struct.
	ErrBadType = errors.New("ctx: member has the wrong type")

	// ErrBadSize reports a value that does not fit the member.
	ErrBadSize = errors.New("ctx: value does not fit the member")

	// ErrNoPerCPU reports a per-CPU request that [Kernel.PerCPU] has not
	// prepared, or a variable that is not per-CPU.
	ErrNoPerCPU = errors.New("ctx: per-CPU area not available")
)

// Kernel builds modelled kernel memory from BTF: objects shaped like the
// kernel's own structs, at fixed addresses in a [Memory] that a run reads as
// [Env.Kernel]. A tracing program finds its way through such objects with
// offsets that CO-RE relocations take from the running kernel's BTF, so the
// objects must be laid out by the same BTF. Only little-endian BTF is
// supported. A Kernel is not safe for concurrent use, and must not be
// changed while a run reads its memory.
type Kernel struct {
	spec *btf.Spec
	mem  Memory
	next uint64

	ksyms map[string]uint64
	syms  map[string]*Object

	vars   map[uint32]varSlot // VAR type ID to its place in a DATASEC
	areas  []percpuArea
	pcpuSz uint32
}

// varSlot is where a DATASEC places a VAR.
type varSlot struct {
	sec    string
	offset uint32
	size   uint32
}

// percpuArea is one CPU's copy of the per-CPU DATASEC.
type percpuArea struct {
	addr uint64
	b    []byte
}

// NewKernel returns an empty Kernel whose objects are shaped by spec.
func NewKernel(spec *btf.Spec) *Kernel {
	return &Kernel{
		spec:  spec,
		next:  KernelBase,
		ksyms: map[string]uint64{},
		syms:  map[string]*Object{},
	}
}

// Memory returns the modelled kernel memory, for [Env.Kernel].
func (k *Kernel) Memory() *Memory { return &k.mem }

// alloc maps size zeroed bytes at a fresh 8-aligned address. Objects are
// separated by an unmapped gap, so that a read past the end of one faults
// instead of reading its neighbour.
func (k *Kernel) alloc(size uint32) (uint64, []byte, error) {
	addr := k.next
	b := make([]byte, size)
	if err := k.mem.Map(addr, b); err != nil {
		return 0, nil, err
	}
	k.next += (uint64(size)+7)&^7 + 8
	return addr, b, nil
}

// Alloc allocates a zeroed object of the named struct or union at a fresh
// 8-aligned address.
func (k *Kernel) Alloc(typeName string) (*Object, error) {
	if k.spec.Order != binary.LittleEndian {
		return nil, fmt.Errorf("ctx: BTF byte order %v is not supported", k.spec.Order)
	}
	var t *btf.Type
	for _, kind := range []btf.Kind{btf.KindStruct, btf.KindUnion} {
		for _, c := range k.spec.TypesByName(typeName, kind) {
			if c.Size > 0 {
				t = c
				break
			}
		}
		if t != nil {
			break
		}
	}
	if t == nil {
		return nil, fmt.Errorf("%w: struct or union %q", ErrNoType, typeName)
	}
	return k.allocType(t.ID, t.Size)
}

func (k *Kernel) allocType(id, size uint32) (*Object, error) {
	addr, b, err := k.alloc(size)
	if err != nil {
		return nil, err
	}
	return &Object{k: k, addr: addr, b: b, id: id}, nil
}

// Ksyms returns the kernel symbols recorded by [Kernel.Ksym] and
// [Kernel.PerCPUObject], by name, for ebpf.WithKsyms. The value of an
// ordinary symbol is its object's address; the value of a per-CPU variable
// is its offset in the per-CPU area. The map is a copy.
func (k *Kernel) Ksyms() map[string]uint64 {
	out := make(map[string]uint64, len(k.ksyms))
	for n, a := range k.ksyms {
		out[n] = a
	}
	return out
}

// index maps each VAR to its place in a DATASEC.
func (k *Kernel) index() {
	if k.vars != nil {
		return
	}
	k.vars = map[uint32]varSlot{}
	for i := range k.spec.Types {
		t := &k.spec.Types[i]
		if t.Kind != btf.KindDatasec {
			continue
		}
		for _, s := range t.Secs {
			if v := k.spec.Type(s.Type); v != nil && v.Kind == btf.KindVar {
				k.vars[s.Type] = varSlot{sec: t.Name, offset: s.Offset, size: s.Size}
			}
		}
	}
	if ds := k.spec.Datasec(percpuSection); ds != nil {
		k.pcpuSz = ds.Size
		for _, s := range ds.Secs {
			k.pcpuSz = max(k.pcpuSz, s.Offset+s.Size)
		}
	}
}

// findVar returns the VAR of that name, preferring a global one, and its
// DATASEC slot.
func (k *Kernel) findVar(name string) (*btf.Type, varSlot, error) {
	k.index()
	var v *btf.Type
	for _, c := range k.spec.TypesByName(name, btf.KindVar) {
		if _, ok := k.vars[c.ID]; !ok {
			continue
		}
		if v == nil || (v.Linkage != btf.LinkageGlobal && c.Linkage == btf.LinkageGlobal) {
			v = c
		}
	}
	if v == nil {
		return nil, varSlot{}, fmt.Errorf("%w: variable %q", ErrNoType, name)
	}
	return v, k.vars[v.ID], nil
}

// Ksym allocates an object for the typed kernel variable of that name, a VAR
// that a DATASEC of the BTF places, and records it for [Kernel.Ksyms]. A
// second call returns the same object. The object has the variable's type,
// which need not be a struct: use the empty path for a scalar.
//
// A per-CPU variable (one in the ".data..percpu" DATASEC) has no single
// object. Its ksym value is its offset in the per-CPU area, and Ksym returns
// the copy of CPU 0, so [Kernel.PerCPU] must have run first; use
// [Kernel.PerCPUObject] for the other CPUs.
func (k *Kernel) Ksym(name string) (*Object, error) {
	if o, ok := k.syms[name]; ok {
		return o, nil
	}
	v, slot, err := k.findVar(name)
	if err != nil {
		return nil, err
	}
	if slot.sec == percpuSection {
		return k.PerCPUObject(name, 0)
	}
	size, err := k.spec.Sizeof(v.Ref)
	if err != nil {
		return nil, fmt.Errorf("ctx: variable %q: %w", name, err)
	}
	o, err := k.allocType(v.Ref, size)
	if err != nil {
		return nil, err
	}
	k.syms[name] = o
	k.ksyms[name] = o.addr
	return o, nil
}

// PerCPU lays out one zeroed copy of the ".data..percpu" DATASEC for each of
// cpus CPUs (at least one) and returns the function for [Env.PerCPUBase]: the
// address of a CPU's copy, or 0 for a CPU at or above cpus. A kernel
// variable's ksym value is its offset in the DATASEC, so the helpers
// bpf_per_cpu_ptr and bpf_this_cpu_ptr land in the copy. The kernel's BTF
// records the offsets; a spec without that DATASEC yields empty areas. Call
// it before taking any per-CPU object, and again with a larger count to
// add CPUs; the areas that exist are kept.
func (k *Kernel) PerCPU(cpus int) func(cpu uint32) uint64 {
	k.index()
	cpus = max(cpus, 1)
	for len(k.areas) < cpus {
		addr, b, err := k.alloc(k.pcpuSz)
		if err != nil {
			panic(err) // cannot happen: addresses come from one counter
		}
		k.areas = append(k.areas, percpuArea{addr: addr, b: b})
	}
	areas := k.areas[:cpus:cpus]
	return func(cpu uint32) uint64 {
		if int(cpu) >= len(areas) {
			return 0
		}
		return areas[cpu].addr
	}
}

// PerCPUObject returns the copy of the per-CPU variable name that CPU cpu
// has, and records the variable's offset for [Kernel.Ksyms]. It fails with
// [ErrNoPerCPU] if [Kernel.PerCPU] has not covered cpu or the variable is not
// in the per-CPU DATASEC.
func (k *Kernel) PerCPUObject(name string, cpu int) (*Object, error) {
	v, slot, err := k.findVar(name)
	if err != nil {
		return nil, err
	}
	if slot.sec != percpuSection {
		return nil, fmt.Errorf("%w: %q is in %q", ErrNoPerCPU, name, slot.sec)
	}
	if cpu < 0 || cpu >= len(k.areas) {
		return nil, fmt.Errorf("%w: CPU %d (PerCPU laid out %d)", ErrNoPerCPU, cpu, len(k.areas))
	}
	size, err := k.spec.Sizeof(v.Ref)
	if err != nil {
		return nil, fmt.Errorf("ctx: variable %q: %w", name, err)
	}
	if uint64(slot.offset)+uint64(size) > uint64(len(k.areas[cpu].b)) {
		return nil, fmt.Errorf("%w: %q lies beyond the area", ErrNoPerCPU, name)
	}
	a := k.areas[cpu]
	k.ksyms[name] = uint64(slot.offset)
	return &Object{
		k:    k,
		addr: a.addr + uint64(slot.offset),
		b:    a.b[slot.offset : slot.offset+size : slot.offset+size],
		id:   v.Ref,
	}, nil
}

// Object is one allocation of a [Kernel]: a struct, union or variable at a
// fixed address. Members are named by dotted paths, such as "cred.uid.val",
// "comm" or "pids[1].pid". A path sees through typedefs, const and volatile,
// and through anonymous structs and unions. It never follows a pointer:
// store one with [Object.SetPtr] and address the pointee's own Object. The
// empty path is the whole object.
type Object struct {
	k    *Kernel
	addr uint64
	b    []byte
	id   uint32
}

// Addr returns the object's kernel address.
func (o *Object) Addr() uint64 { return o.addr }

// Size returns the object's size in bytes.
func (o *Object) Size() int { return len(o.b) }

// field is a resolved path.
type field struct {
	bit  uint64 // offset from the start of the object, in bits
	id   uint32 // type of the member
	bits uint32 // width of a bitfield, else 0
}

func (o *Object) resolve(path string) (field, error) {
	s := o.k.spec
	f := field{id: o.id}
	if path == "" {
		return f, nil
	}
	for _, seg := range strings.Split(path, ".") {
		name, idx, _ := strings.Cut(seg, "[")
		if f.bits != 0 {
			return field{}, fmt.Errorf("%w: %q below a bitfield", ErrBadType, path)
		}
		if name != "" {
			t := s.Strip(f.id)
			if t == nil || (t.Kind != btf.KindStruct && t.Kind != btf.KindUnion) {
				return field{}, fmt.Errorf("%w: %q: %q is not a struct or union", ErrBadType, path, name)
			}
			bit, id, bits, ok := findMember(s, t, name)
			if !ok {
				return field{}, fmt.Errorf("%w: %q in %q", ErrNoMember, name, path)
			}
			f.bit += bit
			f.id, f.bits = id, bits
		} else if idx == "" {
			return field{}, fmt.Errorf("%w: empty element in %q", ErrNoMember, path)
		}
		for idx != "" {
			num, rest, ok := strings.Cut(idx, "]")
			if !ok {
				return field{}, fmt.Errorf("%w: bad index in %q", ErrNoMember, path)
			}
			n, err := strconv.ParseUint(num, 10, 32)
			if err != nil {
				return field{}, fmt.Errorf("%w: bad index %q in %q", ErrNoMember, num, path)
			}
			t := s.Strip(f.id)
			if t == nil || t.Kind != btf.KindArray {
				return field{}, fmt.Errorf("%w: %q is indexed but not an array", ErrBadType, path)
			}
			if n >= uint64(t.Nelems) {
				return field{}, fmt.Errorf("%w: index %d of %d in %q", ErrNoMember, n, t.Nelems, path)
			}
			esz, err := s.Sizeof(t.Ref)
			if err != nil {
				return field{}, err
			}
			f.bit += n * uint64(esz) * 8
			f.id = t.Ref
			idx = strings.TrimPrefix(rest, "[")
			if rest != "" && !strings.HasPrefix(rest, "[") {
				return field{}, fmt.Errorf("%w: bad index in %q", ErrNoMember, path)
			}
		}
	}
	return f, nil
}

// findMember looks a name up in a struct or union, descending into
// anonymous members, and returns its bit offset, type and bitfield width.
func findMember(s *btf.Spec, t *btf.Type, name string) (bit uint64, id, bits uint32, ok bool) {
	for _, m := range t.Members {
		if m.Name == name {
			return uint64(m.Offset), m.Type, m.BitfieldSize, true
		}
	}
	for _, m := range t.Members {
		if m.Name != "" {
			continue
		}
		in := s.Strip(m.Type)
		if in == nil || (in.Kind != btf.KindStruct && in.Kind != btf.KindUnion) {
			continue
		}
		if b, id, bits, ok := findMember(s, in, name); ok {
			return uint64(m.Offset) + b, id, bits, true
		}
	}
	return 0, 0, 0, false
}

// span returns the byte range of the resolved field.
func (o *Object) span(f field) (lo, size uint32, err error) {
	if f.bits != 0 {
		lo = uint32(f.bit / 8)
		size = uint32((f.bit%8 + uint64(f.bits) + 7) / 8)
	} else {
		lo = uint32(f.bit / 8)
		if size, err = o.k.spec.Sizeof(f.id); err != nil {
			return 0, 0, err
		}
	}
	if uint64(lo)+uint64(size) > uint64(len(o.b)) {
		return 0, 0, fmt.Errorf("%w: member lies beyond the object", ErrBadSize)
	}
	return lo, size, nil
}

// scalar reports the width in bits of a scalar field: an integer, enum,
// bool or pointer, or a bitfield of those.
func (o *Object) scalar(path string, f field) (uint32, error) {
	t := o.k.spec.Strip(f.id)
	if t == nil {
		return 0, fmt.Errorf("%w: %q does not resolve", ErrBadType, path)
	}
	var width uint32
	switch t.Kind {
	case btf.KindInt, btf.KindEnum, btf.KindEnum64:
		width = t.Size * 8
	case btf.KindPtr:
		width = 64
	default:
		return 0, fmt.Errorf("%w: %q is a %v", ErrBadType, path, t.Kind)
	}
	if width > 64 {
		return 0, fmt.Errorf("%w: %q is %d bits wide", ErrBadType, path, width)
	}
	if f.bits != 0 {
		width = f.bits
	}
	return width, nil
}

// Offset returns the byte offset of the member from the start of the
// object. It fails for a bitfield.
func (o *Object) Offset(path string) (uint32, error) {
	f, err := o.resolve(path)
	if err != nil {
		return 0, err
	}
	if f.bits != 0 {
		return 0, fmt.Errorf("%w: %q is a bitfield", ErrBadType, path)
	}
	return uint32(f.bit / 8), nil
}

// Has reports whether the path names a member of the object.
func (o *Object) Has(path string) bool {
	_, err := o.resolve(path)
	return err == nil
}

// Set stores v in the integer, enum, bool or pointer member at path. A
// bitfield keeps its neighbouring bits. v must fit the member, either as an
// unsigned number or as a sign-extended negative one, else Set fails with
// [ErrBadSize].
func (o *Object) Set(path string, v uint64) error {
	f, err := o.resolve(path)
	if err != nil {
		return err
	}
	width, err := o.scalar(path, f)
	if err != nil {
		return err
	}
	if width < 64 {
		if hi := int64(v) >> (width - 1); v>>width != 0 && hi != -1 {
			return fmt.Errorf("%w: %#x in %d bits at %q", ErrBadSize, v, width, path)
		}
	}
	if _, _, err := o.span(f); err != nil {
		return err
	}
	for i := uint32(0); i < width; i++ {
		p := f.bit + uint64(i)
		if v>>i&1 != 0 {
			o.b[p/8] |= 1 << (p % 8)
		} else {
			o.b[p/8] &^= 1 << (p % 8)
		}
	}
	return nil
}

// Get returns the integer, enum, bool or pointer member at path, zero
// extended.
func (o *Object) Get(path string) (uint64, error) {
	f, err := o.resolve(path)
	if err != nil {
		return 0, err
	}
	width, err := o.scalar(path, f)
	if err != nil {
		return 0, err
	}
	if _, _, err := o.span(f); err != nil {
		return 0, err
	}
	var v uint64
	for i := uint32(0); i < width; i++ {
		p := f.bit + uint64(i)
		v |= uint64(o.b[p/8]>>(p%8)&1) << i
	}
	return v, nil
}

// SetBytes copies b over the member at path, which must be exactly len(b)
// bytes long.
func (o *Object) SetBytes(path string, b []byte) error {
	f, err := o.resolve(path)
	if err != nil {
		return err
	}
	if f.bits != 0 {
		return fmt.Errorf("%w: %q is a bitfield", ErrBadType, path)
	}
	lo, size, err := o.span(f)
	if err != nil {
		return err
	}
	if int(size) != len(b) {
		return fmt.Errorf("%w: %d bytes for the %d-byte member %q", ErrBadSize, len(b), size, path)
	}
	copy(o.b[lo:], b)
	return nil
}

// SetString stores s and a NUL in the char array at path and zeroes the rest
// of the array. s must be shorter than the array.
func (o *Object) SetString(path, s string) error {
	f, err := o.resolve(path)
	if err != nil {
		return err
	}
	t := o.k.spec.Strip(f.id)
	if f.bits != 0 || t == nil || t.Kind != btf.KindArray {
		return fmt.Errorf("%w: %q is not a char array", ErrBadType, path)
	}
	if e := o.k.spec.Strip(t.Ref); e == nil || e.Kind != btf.KindInt || e.Size != 1 {
		return fmt.Errorf("%w: %q is not a char array", ErrBadType, path)
	}
	if uint32(len(s)) >= t.Nelems {
		return fmt.Errorf("%w: %d bytes and a NUL in the %d-byte array %q", ErrBadSize, len(s), t.Nelems, path)
	}
	lo, size, err := o.span(f)
	if err != nil {
		return err
	}
	clear(o.b[lo : lo+size])
	copy(o.b[lo:], s)
	return nil
}

// SetPtr stores the address of to in the pointer member at path. A nil to
// stores NULL. The pointee's type is not checked.
func (o *Object) SetPtr(path string, to *Object) error {
	f, err := o.resolve(path)
	if err != nil {
		return err
	}
	if t := o.k.spec.Strip(f.id); f.bits != 0 || t == nil || t.Kind != btf.KindPtr {
		return fmt.Errorf("%w: %q is not a pointer", ErrBadType, path)
	}
	if to != nil && to.k != o.k {
		return fmt.Errorf("%w: the pointee belongs to another Kernel", ErrBadType)
	}
	var addr uint64
	if to != nil {
		addr = to.addr
	}
	return o.Set(path, addr)
}
