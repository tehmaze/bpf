package selftests

import (
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/internal/testelf"
)

// Kernel map types (BPF_MAP_TYPE_*), the ones that matter for choosing an
// implementation.
const (
	mapHash           = 1
	mapArray          = 2
	mapProgArray      = 3
	mapPerCPUHash     = 5
	mapPerCPUArray    = 6
	mapLRUHash        = 9
	mapLRUPerCPUHash  = 10
	mapLPMTrie        = 11
	mapHashOfMaps     = 13
	mapSockHash       = 18
	mapSKStorage      = 24
	mapDevmapHash     = 25
	mapInodeStorage   = 28
	mapTaskStorage    = 29
	mapCgrpStorage    = 32
	maxSubstituteSize = 16 << 20
)

// arrayLike lists the map types whose key is a 4-byte index, which this
// module models with an array.
var arrayLike = map[uint32]bool{
	mapArray: true, mapPerCPUArray: true, 8: true, 12: true, 14: true, 15: true,
	16: true, 17: true, 20: true,
}

// hashLike lists the map types that this module models with a hash table.
var hashLike = map[uint32]bool{
	mapHash: true, mapPerCPUHash: true, mapLRUHash: true, mapLRUPerCPUHash: true,
	mapLPMTrie: true, mapHashOfMaps: true, mapSockHash: true, mapSKStorage: true,
	mapDevmapHash: true, mapInodeStorage: true, mapTaskStorage: true, mapCgrpStorage: true,
}

// BuildMaps creates a map of this module for each definition, in order, so
// that an index into defs is an index into the result. Where this module has
// no type of that kind (ring buffers, stack traces, socket maps, ...) it
// substitutes the closest it has and says so in notes, one entry per
// substitution, as "map N: type T substituted by array". An object's defs
// are all built, not only those the program uses, so the indices agree with
// the relocated instructions.
func BuildMaps(defs []testelf.MapDef) (built []maps.Map, notes []string) {
	built = make([]maps.Map, len(defs))
	for i, d := range defs {
		m, note := buildMap(d)
		if init := initialValue(m, d); init != "" {
			note = strings.TrimPrefix(note+"; "+init, "; ")
		}
		built[i] = m
		if note != "" {
			notes = append(notes, fmt.Sprintf("map %d (%s): type %d: %s", i, d.Name, d.Type, note))
		}
	}
	return built, notes
}

// initialValue stores the initial contents of a global data map (.data,
// .rodata), as libbpf does before loading, and returns a note when they do not
// fit the map that was built.
func initialValue(m maps.Map, d testelf.MapDef) string {
	if !d.Internal || len(d.Init) == 0 {
		return ""
	}
	if uint32(len(d.Init)) != m.ValueSize() {
		return "initial value does not fit, left zero"
	}
	if err := m.Update(make([]byte, 4), d.Init, maps.UpdateAny); err != nil {
		return "initial value not stored: " + err.Error()
	}
	return ""
}

func buildMap(d testelf.MapDef) (m maps.Map, note string) {
	vsize, entries := d.ValueSize, d.MaxEntries
	if entries == 0 {
		entries = 1
	}
	switch {
	case d.Err != nil:
		note = "definition error, substituted by array"
	case d.Type == mapProgArray:
		return maps.NewProgArray(entries), ""
	case len(d.JumpTable) > 0:
		// A gotox jump table: entries are instruction slots of the linked
		// program, as testelf rebased them.
		return maps.NewInsnArray(d.JumpTable...), ""
	case arrayLike[d.Type] && vsize > 0:
		note = ""
	case hashLike[d.Type] && d.KeySize > 0 && vsize > 0:
		return maps.NewHash(d.KeySize, vsize, entries), note
	default:
		note = "no such map type, substituted by array"
	}
	if vsize == 0 {
		vsize = 8
	}
	if uint64(vsize) > maxSubstituteSize {
		vsize = 8
		note = "value too large, substituted by array of 8 bytes"
	}
	if uint64(vsize)*uint64(entries) > maxSubstituteSize {
		entries = max(maxSubstituteSize/vsize, 1)
		if note == "" {
			note = "entries capped"
		}
	}
	return maps.NewArray(vsize, entries), note
}

// preExecution lists, per object, the map that test_loader's caller seeds
// before running programs (prog_tests/verifier.c: init_test_val_map).
var preExecution = map[string]string{
	"verifier_array_access.bpf.o":    "map_array_ro",
	"verifier_value_ptr_arith.bpf.o": "map_array_48b",
}

// Seed puts into the maps of a case the values that the kernel's test
// runner puts there before it runs the program: a struct test_val {
// unsigned index; int foo[11]; } with index = 28 and foo[6] = 0xabcdef12 at
// key 0 of the array map named in preExecution. It does nothing for other
// objects and returns an error if the map is missing or rejects the value.
func Seed(c *Case, built []maps.Map) error {
	name, ok := preExecution[c.File]
	if !ok {
		return nil
	}
	for i, d := range c.Maps {
		if d.Name != name {
			continue
		}
		val := make([]byte, built[i].ValueSize())
		if len(val) < 32 {
			return fmt.Errorf("seed %s: value size %d is too small", name, len(val))
		}
		binary.LittleEndian.PutUint32(val[0:], 28)
		binary.LittleEndian.PutUint32(val[4+6*4:], 0xabcdef12)
		return built[i].Update(make([]byte, built[i].KeySize()), val, maps.UpdateAny)
	}
	return fmt.Errorf("seed: map %s not found in %s", name, c.File)
}

// SeedValue returns what [Seed] writes, for a runner that fills real kernel
// maps: the index in c.Maps of the array map to seed and the value for key 0
// (a zeroed struct test_val of the map's value size with index = 28 and
// foo[6] = 0xabcdef12). ok is false for objects that need no seeding, or when
// the map is missing or too small for the struct.
func SeedValue(c *Case) (index int, value []byte, ok bool) {
	name, found := preExecution[c.File]
	if !found {
		return 0, nil, false
	}
	for i, d := range c.Maps {
		if d.Name != name {
			continue
		}
		if d.ValueSize < 32 {
			return 0, nil, false
		}
		val := make([]byte, d.ValueSize)
		binary.LittleEndian.PutUint32(val[0:], 28)
		binary.LittleEndian.PutUint32(val[4+6*4:], 0xabcdef12)
		return i, val, true
	}
	return 0, nil, false
}
