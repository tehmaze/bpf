package ciliumebpf

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	cebpf "github.com/cilium/ebpf"
	cbtf "github.com/cilium/ebpf/btf"

	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/object"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// bpfFSleepable is BPF_F_SLEEPABLE, the program load flag of sleepable
// programs.
const bpfFSleepable = 1 << 4

// bpfFRdonlyProg is BPF_F_RDONLY_PROG, the map flag of maps the program may
// only read.
const bpfFRdonlyProg = 1 << 7

// FromCollectionSpec converts a collection that cilium read from an ELF
// object.
//
// Programs convert as follows. Name, section name, type, attach type, attach
// point and license map directly, and the sleepable load flag becomes
// [object.Program.Sleepable]. cilium has linked the subprograms of a program
// behind its body by the time it returns the spec, so the instructions are
// converted as one stream: map references resolve to indices into
// [object.Collection.Maps], and calls and function addresses resolve against
// the symbols of the stream. [object.Program.Subprograms] is recovered from
// the same symbols. A program that cannot be converted keeps its place with
// a nil [object.Program.Instructions] and an [object.Program.Err], like
// [object.Load] reports it: [object.ErrCORE] for CO-RE relocations (this
// adapter has no target BTF to apply them with), [object.ErrKfunc] for kfunc
// calls, [object.ErrKconfig] for a .kconfig extern and
// [object.ErrUnsupportedReloc] for any other reference left unresolved.
//
// The result leaves [object.Program.Raw], [object.Program.FuncInfo],
// [object.Program.Lines] and [object.Program.CORE] empty: cilium does not
// keep the unrelocated body or the line tables in the spec.
//
// A map converts to a [object.MapSpec] with the same type, sizes, flags,
// pinning and map extra. A map named with a leading dot (.data, .rodata,
// .bss and their suffixed variants) is a global data map: Internal, with the
// content of its only entry as Init, and ReadOnly for .rodata. A program
// array or map-in-map gets its initial entries as Slots.
//
// BTF is rebuilt from the types of the spec, so type IDs are those of the
// rebuilt BTF, which is also what the Key and Value of the maps refer to.
// It is nil when the spec has no types.
func FromCollectionSpec(spec *cebpf.CollectionSpec) (*object.Collection, error) {
	if spec == nil {
		return nil, errors.New("ciliumebpf: nil collection spec")
	}

	c := &object.Collection{ByteOrder: spec.ByteOrder}

	var builder *cbtf.Builder
	if spec.Types != nil {
		var types []cbtf.Type
		for t, err := range spec.Types.All() {
			if err != nil {
				return nil, fmt.Errorf("ciliumebpf: iterate types: %w", err)
			}
			types = append(types, t)
		}
		var err error
		builder, err = cbtf.NewBuilder(types, nil)
		if err != nil {
			return nil, fmt.Errorf("ciliumebpf: build BTF: %w", err)
		}
	}

	names := mapOrder(spec.Maps)
	index := make(map[string]int, len(names))
	for i, name := range names {
		index[name] = i
	}
	for _, name := range names {
		ms, err := fromMapSpec(name, spec.Maps[name], index, builder)
		if err != nil {
			return nil, err
		}
		c.Maps = append(c.Maps, ms)
	}

	for _, name := range programOrder(spec.Programs) {
		ps := spec.Programs[name]
		c.Programs = append(c.Programs, fromProgramSpec(ps, index))
		if c.License == "" {
			c.License = ps.License
		}
		if c.KernelVersion == 0 {
			c.KernelVersion = ps.KernelVersion
		}
	}

	if builder != nil {
		raw, err := builder.Marshal(nil, &cbtf.MarshalOptions{Order: spec.ByteOrder})
		if err != nil {
			return nil, fmt.Errorf("ciliumebpf: marshal BTF: %w", err)
		}
		c.BTF, err = btf.Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("ciliumebpf: parse rebuilt BTF: %w", err)
		}
	}
	return c, nil
}

// isInternal reports whether the map is a global data map.
func isInternal(name string) bool {
	return strings.HasPrefix(name, ".")
}

// mapOrder returns the map names: declared maps by name, then global data
// maps by name.
func mapOrder(m map[string]*cebpf.MapSpec) []string {
	var declared, internal []string
	for name := range m {
		if isInternal(name) {
			internal = append(internal, name)
		} else {
			declared = append(declared, name)
		}
	}
	slices.Sort(declared)
	slices.Sort(internal)
	return append(declared, internal...)
}

// programOrder returns the program names by section name, then name.
func programOrder(m map[string]*cebpf.ProgramSpec) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	slices.SortFunc(names, func(a, b string) int {
		if c := strings.Compare(m[a].SectionName, m[b].SectionName); c != 0 {
			return c
		}
		return strings.Compare(a, b)
	})
	return names
}

func fromMapSpec(name string, ms *cebpf.MapSpec, index map[string]int, builder *cbtf.Builder) (*object.MapSpec, error) {
	out := &object.MapSpec{
		Name:       name,
		Type:       maps.Type(ms.Type),
		KeySize:    ms.KeySize,
		ValueSize:  ms.ValueSize,
		MaxEntries: ms.MaxEntries,
		Flags:      ms.Flags,
		MapExtra:   ms.MapExtra,
		Pinning:    uint32(ms.Pinning),
	}

	if builder != nil {
		var err error
		if ms.Key != nil {
			id, err2 := builder.Add(ms.Key)
			out.Key, err = uint32(id), err2
		}
		if err == nil && ms.Value != nil {
			id, err2 := builder.Add(ms.Value)
			out.Value, err = uint32(id), err2
		}
		if err != nil {
			return nil, fmt.Errorf("ciliumebpf: map %q: add BTF type: %w", name, err)
		}
	}

	if isInternal(name) {
		out.Internal = true
		out.ReadOnly = strings.HasPrefix(name, ".rodata") || ms.Flags&bpfFRdonlyProg != 0
		out.Init = make([]byte, ms.ValueSize)
		if len(ms.Contents) == 1 {
			if v, ok := ms.Contents[0].Value.([]byte); ok {
				out.Init = slices.Clone(v)
			}
		}
	}

	if ms.InnerMap != nil && ms.InnerMap != ms {
		inner, err := fromMapSpec(ms.InnerMap.Name, ms.InnerMap, nil, builder)
		if err != nil {
			return nil, err
		}
		out.Inner = inner
	}

	if !out.Internal {
		for _, kv := range ms.Contents {
			key, ok := kv.Key.(uint32)
			if !ok {
				continue
			}
			slot := object.MapSlot{Index: key, Map: -1}
			target, ok := kv.Value.(string)
			if !ok {
				continue
			}
			if ms.Type == cebpf.ProgramArray {
				slot.Program = target
			} else if i, found := index[target]; found {
				slot.Map = i
			} else {
				continue
			}
			out.Slots = append(out.Slots, slot)
		}
	}
	return out, nil
}

func fromProgramSpec(ps *cebpf.ProgramSpec, index map[string]int) *object.Program {
	p := &object.Program{
		Name:       ps.Name,
		Section:    ps.SectionName,
		Type:       progs.Type(ps.Type),
		AttachType: progs.AttachType(ps.AttachType),
		AttachTo:   ps.AttachTo,
		Sleepable:  ps.Flags&bpfFSleepable != 0,
	}

	var errs []error
	used := make(map[int]bool)
	var missing []string

	for iter := ps.Instructions.Iterate(); iter.Next(); {
		ins := iter.Ins
		if cbtf.CORERelocationMetadata(ins) != nil {
			errs = append(errs, fmt.Errorf("%w: instruction %d", object.ErrCORE, iter.Index))
		}
		if ins.IsKfuncCall() {
			errs = append(errs, fmt.Errorf("%w: instruction %d", object.ErrKfunc, iter.Index))
		}
		if sym := ins.Symbol(); sym != "" && sym != ps.Name {
			p.Subprograms = append(p.Subprograms, sym)
		}
	}

	lookup := func(name string) (int, bool) {
		i, ok := index[name]
		if ok {
			used[i] = true
		} else {
			missing = append(missing, name)
		}
		return i, ok
	}
	insns, err := FromInstructions(ps.Instructions, MapIndex(lookup))
	if err != nil {
		for _, name := range missing {
			sentinel := object.ErrUnsupportedReloc
			if strings.HasPrefix(name, ".kconfig") {
				sentinel = object.ErrKconfig
			}
			errs = append(errs, fmt.Errorf("%w: map %q", sentinel, name))
		}
		if len(missing) == 0 {
			errs = append(errs, fmt.Errorf("%w: %w", object.ErrUnsupportedReloc, err))
		}
	}

	if len(errs) > 0 {
		p.Err = errors.Join(errs...)
		return p
	}

	p.Instructions = insns
	for i := range used {
		p.Maps = append(p.Maps, i)
	}
	slices.Sort(p.Maps)
	return p
}
