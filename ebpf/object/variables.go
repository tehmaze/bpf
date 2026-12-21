package object

import (
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

	"github.com/tehmaze/bpf/ebpf/btf"
)

var (
	// ErrUnknownVariable marks a name that no global variable of the object
	// has, or that two variables share.
	ErrUnknownVariable = errors.New("object: unknown variable")

	// ErrVariableSize marks a value whose size is not that of the variable.
	ErrVariableSize = errors.New("object: value size differs from the variable")
)

// VariableSpec is a global variable of an object: a variable of one of its
// global data sections (.data, .rodata, .bss, .percpu and their ".suffix"
// variants, such as Cilium's ".rodata.config"), which lives in the value of
// that section's internal map. Set changes the bytes the map starts with, as
// cilium/ebpf's VariableSpec.Set and a libbpf skeleton's writes to its data
// sections do, before the maps are made.
type VariableSpec struct {
	// Name is the variable's name.
	Name string

	// Section is the data section that holds it.
	Section string

	// Map is the index in [Collection.Maps] of the section's internal map.
	Map int

	// Offset and Size are the variable's place in the section, from its ELF
	// symbol.
	Offset, Size uint32

	// Type is the BTF type of the variable's value, the type of its VAR in
	// the section's DATASEC; 0 for an object without BTF.
	Type uint32

	// ReadOnly marks a variable of a .rodata section, which programs cannot
	// write: once the map is frozen the verifier takes its bytes as known.
	ReadOnly bool

	coll *Collection
}

// Variables returns the global variables of the object, by section and then
// offset. Variables of an arena, of .kconfig and of .ksyms are not listed:
// they are not in a data section's map.
func (c *Collection) Variables() []*VariableSpec { return c.vars }

// Variable returns the global variable called name. A name that no
// variable has, or that two have (statics of different files or sections),
// gives an error that wraps [ErrUnknownVariable].
func (c *Collection) Variable(name string) (*VariableSpec, error) {
	var found *VariableSpec
	for _, v := range c.vars {
		if v.Name != name {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("%w: %q names more than one variable", ErrUnknownVariable, name)
		}
		found = v
	}
	if found == nil {
		return nil, fmt.Errorf("%w: %q", ErrUnknownVariable, name)
	}
	return found, nil
}

// Set stores value in the variable: the initial value of its map, so that
// the maps that [Collection.NewMaps] and [Collection.NewVM] make afterwards,
// and the maps a loader creates from [MapSpec.Init], hold it. Maps made
// before are not changed. A variable of a read-only section can be set: that
// is how a loader configures an object.
//
// A []byte is stored as it is. Any other value is encoded with
// [binary.Write] in the object's byte order, so it must have a fixed size:
// an integer type of the variable's size, an array or a struct of fixed-size
// fields. The size must be the variable's, or the error wraps
// [ErrVariableSize].
func (v *VariableSpec) Set(value any) error {
	b, err := v.encode(value)
	if err != nil {
		return err
	}
	m := v.coll.Maps[v.Map]
	if int(v.Offset)+len(b) > len(m.Init) {
		return fmt.Errorf("object: variable %s: offset %d and size %d exceed its section's %d bytes", v.Name, v.Offset, len(b), len(m.Init))
	}
	copy(m.Init[v.Offset:], b)
	return nil
}

// Get reads the variable's current value, as Set would store it, into the
// value that value points to, or into a []byte of the variable's size.
func (v *VariableSpec) Get(value any) error {
	m := v.coll.Maps[v.Map]
	if int(v.Offset)+int(v.Size) > len(m.Init) {
		return fmt.Errorf("object: variable %s: offset %d and size %d exceed its section's %d bytes", v.Name, v.Offset, v.Size, len(m.Init))
	}
	cur := m.Init[v.Offset : v.Offset+v.Size]
	if b, ok := value.([]byte); ok {
		if len(b) != int(v.Size) {
			return fmt.Errorf("%w: %s has %d bytes, the buffer %d", ErrVariableSize, v.Name, v.Size, len(b))
		}
		copy(b, cur)
		return nil
	}
	if n := binary.Size(value); n != int(v.Size) {
		return fmt.Errorf("%w: %s has %d bytes, a %T %d", ErrVariableSize, v.Name, v.Size, value, n)
	}
	if _, err := binary.Decode(cur, v.coll.ByteOrder, value); err != nil {
		return fmt.Errorf("object: variable %s: %w", v.Name, err)
	}
	return nil
}

// encode returns the bytes of value for the variable.
func (v *VariableSpec) encode(value any) ([]byte, error) {
	if b, ok := value.([]byte); ok {
		if len(b) != int(v.Size) {
			return nil, fmt.Errorf("%w: %s has %d bytes, the value %d", ErrVariableSize, v.Name, v.Size, len(b))
		}
		return b, nil
	}
	if n := binary.Size(value); n != int(v.Size) {
		return nil, fmt.Errorf("%w: %s has %d bytes, a %T %d", ErrVariableSize, v.Name, v.Size, value, n)
	}
	b, err := binary.Append(nil, v.coll.ByteOrder, value)
	if err != nil {
		return nil, fmt.Errorf("object: variable %s: %w", v.Name, err)
	}
	return b, nil
}

// fixDatasecs does what libbpf's btf_fixup_datasec does to the types of
// c.BTF: clang leaves the size of a DATASEC, and the offsets of its
// variables, at 0 for the loader to fill in from the ELF section and
// symbols. The variables are then ordered by offset. A DATASEC without an
// ELF section of its name (.kconfig, .ksyms) is left alone. [btf.Spec.Raw]
// still returns the bytes as they were.
func (l *loader) fixDatasecs() {
	b := l.coll.BTF
	if b == nil {
		return
	}
	for i := range b.Types {
		t := &b.Types[i]
		if t.Kind != btf.KindDatasec {
			continue
		}
		idx, s := l.section(t.Name)
		if s == nil {
			continue
		}
		if t.Size == 0 {
			t.Size = uint32(s.Size)
		}
		syms := map[string]elf.Symbol{}
		for _, n := range l.dataSyms(idx) {
			sym := l.syms[n-1]
			syms[sym.Name] = sym
		}
		for j := range t.Secs {
			si := &t.Secs[j]
			v := b.Type(si.Type)
			if v == nil || v.Kind != btf.KindVar {
				continue
			}
			if sym, ok := syms[v.Name]; ok {
				si.Offset = uint32(sym.Value)
				if si.Size == 0 {
					si.Size = uint32(sym.Size)
				}
			}
		}
		slices.SortStableFunc(t.Secs, func(x, y btf.SecInfo) int { return int(x.Offset) - int(y.Offset) })
	}
}

// variables lists the global variables of the data sections that have an
// internal map: from the section's DATASEC when there is BTF, else from the
// section's ELF symbols of type OBJECT.
func (l *loader) variables() {
	for secIdx, mapIdx := range l.dataMap {
		m := l.coll.Maps[mapIdx]
		if m.Err != nil {
			continue
		}
		s := l.f.Sections[secIdx]
		var vars []*VariableSpec
		if ds := l.coll.BTF.Datasec(s.Name); ds != nil {
			for _, si := range ds.Secs {
				v := l.coll.BTF.Type(si.Type)
				if v == nil || v.Kind != btf.KindVar {
					continue
				}
				vars = append(vars, &VariableSpec{Name: v.Name, Offset: si.Offset, Size: si.Size, Type: v.Ref})
			}
		} else {
			for _, n := range l.dataSyms(secIdx) {
				sym := l.syms[n-1]
				if elf.ST_TYPE(sym.Info) == elf.STT_OBJECT && sym.Size > 0 {
					vars = append(vars, &VariableSpec{Name: sym.Name, Offset: uint32(sym.Value), Size: uint32(sym.Size)})
				}
			}
		}
		for _, v := range vars {
			v.Section, v.Map, v.ReadOnly, v.coll = s.Name, mapIdx, m.ReadOnly, l.coll
		}
		l.coll.vars = append(l.coll.vars, vars...)
	}
	slices.SortStableFunc(l.coll.vars, func(x, y *VariableSpec) int {
		if x.Map != y.Map {
			return x.Map - y.Map
		}
		return int(x.Offset) - int(y.Offset)
	})
}
