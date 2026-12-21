package ciliumdiff

import (
	"fmt"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/object"
)

// CtxIn is the part of struct __sk_buff that a scenario gives the run as
// ctx_in: the fields BPF_PROG_TEST_RUN accepts on a tc program that this
// harness sets. Everything else is what the kernel's test run sets, which the
// interpreter's context follows.
type CtxIn struct {
	Mark, Priority, TCIndex uint32
	CB                      [5]uint32
}

// Fill puts one element in a map before the run. Key and Value are laid out
// from the BTF types of the map as the object declares them. A map whose key
// is a plain integer takes the key as [Set]("", n).
type Fill struct {
	Map   string
	Key   []Assign
	Value []Assign
}

// Slot puts a program of the object in a program array before the run, for
// the arrays that a loader fills by other rules than the "tail:" tags: the
// per-endpoint policy programs, for instance, which the agent installs under
// the endpoint's id.
type Slot struct {
	Map     string
	Index   uint32
	Program string
}

// Scenario is one run of one program.
type Scenario struct {
	// Name labels the run in reports.
	Name string

	// Entry is the program that runs, by function name.
	Entry string

	// Frame is the packet, an Ethernet frame.
	Frame []byte

	// Ctx is ctx_in.
	Ctx CtxIn

	// Config sets the object's variables before its maps are created.
	Config Config

	// Fills are the map elements that exist before the run, in order.
	Fills []Fill

	// Slots are the programs put in program arrays besides the tail call
	// targets, which every run installs from the object's decl tags.
	Slots []Slot

	// Kernel is the release that the interpreter models, and the one the
	// scenario is compared with; the zero value is the newest.
	Kernel bpf.KernelVersion

	// Masks are the exclusions of the comparison.
	Masks Masks

	// Trace, if set, is called for every lookup, update and delete that the
	// interpreter's programs make on a map, with whether it found or did
	// the thing. It is how a scenario's author finds the maps a path reads.
	// Only hash, LRU hash and LPM maps are traced.
	Trace func(op, name string, key []byte, ok bool)
}

// typesOf collects the BTF types of the maps of an object.
func typesOf(c *object.Collection) Types {
	ty := Types{Fields: NewFields(c.BTF), Maps: map[string]MapTypes{}}
	for _, m := range c.Maps {
		if m.Internal {
			mt := MapTypes{}
			for _, v := range c.Variables() {
				if v.Section == m.Name {
					mt.Vars = append(mt.Vars, VarSpan{Name: v.Name, Off: v.Offset, Size: v.Size, Type: v.Type})
				}
			}
			ty.Maps[m.Name] = mt
			continue
		}
		ty.Maps[m.Name] = MapTypes{Key: m.Key, Value: m.Value}
	}
	return ty
}

// encodeFill lays out the key and value of a fill.
func encodeFill(c *object.Collection, f Fill) (key, value []byte, err error) {
	spec := c.Map(f.Map)
	if spec == nil {
		return nil, nil, fmt.Errorf("ciliumdiff: fill: the object has no map %q", f.Map)
	}
	if spec.Key == 0 || spec.Value == 0 {
		return nil, nil, fmt.Errorf("ciliumdiff: fill %s: the map has no BTF key or value type", f.Map)
	}
	fl := NewFields(c.BTF)
	if key, err = fl.Encode(spec.Key, f.Key...); err != nil {
		return nil, nil, fmt.Errorf("ciliumdiff: fill %s key: %w", f.Map, err)
	}
	if value, err = fl.Encode(spec.Value, f.Value...); err != nil {
		return nil, nil, fmt.Errorf("ciliumdiff: fill %s value: %w", f.Map, err)
	}
	if uint32(len(key)) != spec.KeySize || uint32(len(value)) != spec.ValueSize {
		return nil, nil, fmt.Errorf("ciliumdiff: fill %s: BTF sizes %d/%d, the map %d/%d", f.Map, len(key), len(value), spec.KeySize, spec.ValueSize)
	}
	return key, value, nil
}

// dumpable says whether the contents of a map type can be listed.
func dumpable(t maps.Type) bool {
	switch t {
	case maps.TypeHash, maps.TypeLRUHash, maps.TypeLPMTrie, maps.TypeArray,
		maps.TypePerCPUArray, maps.TypePerCPUHash, maps.TypeLRUPerCPUHash:
		return true
	}
	return false
}

// perCPU says whether the map keeps one value per CPU.
func perCPU(t maps.Type) bool {
	return t == maps.TypePerCPUArray || t == maps.TypePerCPUHash || t == maps.TypeLRUPerCPUHash
}

// round8 is the stride of a per-CPU value in the syscall's layout.
func round8(n uint32) uint32 { return (n + 7) &^ 7 }

// splitCPUs cuts the buffer of a per-CPU lookup into the values of the CPUs.
func splitCPUs(buf []byte, valueSize uint32) [][]byte {
	stride := int(round8(valueSize))
	var out [][]byte
	for off := 0; off+stride <= len(buf); off += stride {
		out = append(out, append([]byte(nil), buf[off:off+int(valueSize)]...))
	}
	return out
}

// maxEntriesCap bounds the maps with many entries in both worlds, so that a
// guest with little memory can create them: the kernel preallocates LRU
// and plain hash maps. Nothing in a scenario gets near it.
const maxEntriesCap = 65536

// perfEventCPUs is the size given to a perf event array that declares none.
// The guests have at most this many CPUs, and nothing reads the events.
const perfEventCPUs = 64

// CapEntries lowers the capacity of the big hash maps of coll to
// maxEntriesCap, and gives a perf event array without entries one per
// possible CPU, as a loader does. Both sides of a comparison must do it,
// since a map's capacity decides when it evicts.
func CapEntries(coll *object.Collection) {
	for _, m := range coll.Maps {
		switch m.Type {
		case maps.TypeHash, maps.TypeLRUHash, maps.TypePerCPUHash, maps.TypeLRUPerCPUHash:
			if m.MaxEntries > maxEntriesCap && m.Flags&0x1 == 0 { // not BPF_F_NO_PREALLOC
				m.MaxEntries = maxEntriesCap
			}
		case maps.TypePerfEventArray:
			// A loader sizes a perf event array that declares no entries
			// to the number of possible CPUs; the kernel refuses zero.
			if m.MaxEntries == 0 {
				m.MaxEntries = perfEventCPUs
			}
		}
	}
}
