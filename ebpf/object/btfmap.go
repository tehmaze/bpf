package object

import (
	"fmt"

	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// parseBTFMap fills def from the struct st. The struct's members are
// pointers whose pointee encodes the attribute: an array of N elements for
// __uint(name, N), the type for __type(name, T), and for __array(values, T) an
// array of pointers to T. It returns the byte offset of the "values" member,
// or -1 when there is none. inner is set for a map template, which cannot
// have values of its own.
func parseBTFMap(b *btf.Spec, st *btf.Type, def *MapSpec, inner bool) (valuesOff int64, err error) {
	valuesOff = -1
	if st == nil || st.Kind != btf.KindStruct {
		return -1, fmt.Errorf("%w: %q is not a struct", ErrUnsupportedMap, def.Name)
	}
	var haveType bool
	var keyType, valType uint32
	var haveKeySize, haveValSize bool
	var values *btf.Member
	for i, m := range st.Members {
		if m.Name == "values" {
			values = &st.Members[i]
			valuesOff = int64(m.Offset / 8)
			continue
		}
		if e := b.Type(m.Type); m.Name == "map_extra" && e != nil && (e.Kind == btf.KindEnum || e.Kind == btf.KindEnum64) {
			// __ulong(map_extra, V) is an enum with the single value V.
			if len(e.Enums) != 1 {
				return -1, fmt.Errorf("%w: %q map_extra is an enum of %d values", ErrUnsupportedMap, def.Name, len(e.Enums))
			}
			def.MapExtra = e.Enums[0].Value
			continue
		}
		p := b.Type(m.Type)
		if p == nil || p.Kind != btf.KindPtr {
			return -1, fmt.Errorf("%w: %q member %q is not a pointer", ErrUnsupportedMap, def.Name, m.Name)
		}
		switch m.Name {
		case "type", "max_entries", "map_flags", "key_size", "value_size", "numa_node", "map_extra", "pinning":
			a := b.Type(p.Ref)
			if a == nil || a.Kind != btf.KindArray {
				return -1, fmt.Errorf("%w: %q member %q is not __uint", ErrUnsupportedMap, def.Name, m.Name)
			}
			switch m.Name {
			case "type":
				def.Type, haveType = maps.Type(a.Nelems), true
			case "max_entries":
				def.MaxEntries = a.Nelems
			case "map_flags":
				def.Flags = a.Nelems
			case "map_extra":
				def.MapExtra = uint64(a.Nelems)
			case "pinning":
				def.Pinning = a.Nelems
			case "key_size":
				def.KeySize, haveKeySize = a.Nelems, true
			case "value_size":
				def.ValueSize, haveValSize = a.Nelems, true
			}
		case "key":
			keyType = p.Ref
		case "value":
			valType = p.Ref
		default:
			return -1, fmt.Errorf("%w: %q has unknown member %q", ErrUnsupportedMap, def.Name, m.Name)
		}
	}
	if !haveType {
		return -1, fmt.Errorf("%w: %q has no type", ErrUnsupportedMap, def.Name)
	}
	def.Key, def.Value = keyType, valType
	for _, c := range []struct {
		name string
		id   uint32
		have bool
		size *uint32
	}{
		{"key", keyType, haveKeySize, &def.KeySize},
		{"value", valType, haveValSize, &def.ValueSize},
	} {
		if c.id == 0 {
			continue
		}
		n, err := b.Sizeof(c.id)
		if err != nil {
			return -1, fmt.Errorf("%w: %q %s: %w", ErrUnsupportedMap, def.Name, c.name, err)
		}
		if c.have && *c.size != n {
			return -1, fmt.Errorf("%w: %q %s_size %d does not match the size %d of its type", ErrUnsupportedMap, def.Name, c.name, *c.size, n)
		}
		*c.size = n
	}
	// The kernel fixes the value (and, for arrays, key) size of these.
	switch def.Type {
	case maps.TypeProgArray, maps.TypeArrayOfMaps, maps.TypeHashOfMaps:
		if def.ValueSize == 0 {
			def.ValueSize = 4
		}
		if def.KeySize == 0 && def.Type != maps.TypeHashOfMaps {
			def.KeySize = 4
		}
	}
	if values == nil {
		return -1, nil
	}
	if inner {
		return -1, fmt.Errorf("%w: %q: an inner map cannot have values", ErrUnsupportedMap, def.Name)
	}
	arr := b.Type(values.Type)
	var ptr *btf.Type
	if arr != nil && arr.Kind == btf.KindArray {
		ptr = b.Type(arr.Ref)
	}
	if ptr == nil || ptr.Kind != btf.KindPtr {
		return -1, fmt.Errorf("%w: %q: values is not an array of pointers", ErrUnsupportedMap, def.Name)
	}
	target := b.Strip(ptr.Ref)
	switch {
	case target != nil && target.Kind == btf.KindFuncProto && def.Type == maps.TypeProgArray:
	case target != nil && target.Kind == btf.KindStruct && (def.Type == maps.TypeArrayOfMaps || def.Type == maps.TypeHashOfMaps):
		def.Inner = &MapSpec{}
		if _, err := parseBTFMap(b, target, def.Inner, true); err != nil {
			return -1, fmt.Errorf("%w: %q inner map: %w", ErrUnsupportedMap, def.Name, err)
		}
	default:
		return -1, fmt.Errorf("%w: %q: values does not fit a map of type %v", ErrUnsupportedMap, def.Name, def.Type)
	}
	return valuesOff, nil
}
