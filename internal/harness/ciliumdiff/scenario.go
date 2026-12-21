package ciliumdiff

import (
	"fmt"
	"slices"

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

// Object is one load of an object file: its own maps, programs and
// variables. The same file can be loaded twice, as the agent loads bpf_lxc
// for every endpoint, with different variables.
type Object struct {
	// Name identifies the object in steps.
	Name string

	// File is the object file in the object directory.
	File string

	// Config sets the object's variables.
	Config Config

	// Slots are the programs put in program arrays besides the tail call
	// targets, which every load installs from the object's decl tags.
	Slots []Slot

	// Fills are the map elements only this object gets, after the plan's.
	Fills []Fill
}

// Step is one packet run through one program of one object.
type Step struct {
	// Name labels the step in reports.
	Name string

	// Object and Entry say which program runs.
	Object, Entry string

	// Frame is the packet, an Ethernet frame.
	Frame []byte

	// Ctx is ctx_in, for the programs that take one (tc).
	Ctx CtxIn

	// Masks are the exclusions of this step, added to the plan's.
	Masks Masks

	// Expect is what the step is for: its return value, and the evidence
	// of its path. Both sides are held to it, apart from the comparison.
	Expect Expect
}

// Plan is a sequence of steps over a set of objects. Every object is loaded
// once on each side, and the maps keep their contents from step to step. The
// objects of Cilium share their global maps, which are pinned; the plan does
// the same with Carry, and the fills it applies to every object that has the
// map.
type Plan struct {
	// Name labels the plan.
	Name string

	// Kernel is the release that the interpreter models, and the one the
	// plan is compared with; the zero value is the newest.
	Kernel bpf.KernelVersion

	Objects []Object

	// Fills are map elements that every object with the map gets before the
	// first step.
	Fills []Fill

	// Carry names the maps that the steps change and that the objects
	// share: after each step the contents of these maps, in the object that
	// ran, replace the contents in the next object to run. A map that an
	// object does not have is skipped.
	Carry []string

	Steps []Step

	// Refused names, by object, the tail call targets that the kernel
	// refused to load. [NewKernelWorld] fills it; the interpreter leaves the
	// same programs out of their arrays, so that both sides miss the tail
	// call. Create the kernel world first.
	Refused map[string][]string

	// Log, if not nil, is told what a plan leaves out of an object that
	// lacks it: a variable, or a map that a fill or a slot names. A plan
	// that is made for one release runs over the objects of another this
	// way; a step that then cannot reach its path fails on its own.
	Log func(format string, args ...any)

	// Masks are the exclusions of every step.
	Masks Masks
}

// entries lists the programs that the steps run in the object.
func (p *Plan) entries(obj string) []string {
	var out []string
	for _, st := range p.Steps {
		if st.Object == obj && !slices.Contains(out, st.Entry) {
			out = append(out, st.Entry)
		}
	}
	return out
}

// StepMasks returns the exclusions of a step: the plan's and its own.
func (p *Plan) StepMasks(st Step) Masks {
	return Masks{
		Values: append(slices.Clone(p.Masks.Values), st.Masks.Values...),
		Ctx:    append(slices.Clone(p.Masks.Ctx), st.Masks.Ctx...),
	}
}

// fills returns what an object gets before the first step: the plan's fills
// for the maps it has, then its own.
func (p *Plan) fills(coll *object.Collection, o *Object) []Fill {
	var out []Fill
	for _, f := range p.Fills {
		if coll.Map(f.Map) != nil {
			out = append(out, f)
		}
	}
	for _, f := range o.Fills {
		if coll.Map(f.Map) == nil {
			p.logf("object %s: no map %s: fill left out", o.Name, f.Map)
			continue
		}
		out = append(out, f)
	}
	return out
}

// slots returns the slots of an object whose program array it has.
func (p *Plan) slots(coll *object.Collection, o *Object) []Slot {
	var out []Slot
	for _, s := range o.Slots {
		if coll.Map(s.Map) == nil || coll.Program(s.Program) == nil {
			p.logf("object %s: no %s or program %s: slot left out", o.Name, s.Map, s.Program)
			continue
		}
		out = append(out, s)
	}
	return out
}

// applyConfig sets the variables of the object, leaving out the ones it does
// not have.
func (p *Plan) applyConfig(coll *object.Collection, o *Object) error {
	return o.Config.Apply(coll, func(name string) {
		p.logf("object %s: no variable %s: left out", o.Name, name)
	})
}

func (p *Plan) logf(format string, args ...any) {
	if p.Log != nil {
		p.Log(format, args...)
	}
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

// CapEntries lowers the capacity of the big hash maps of coll to
// maxEntriesCap. Both sides of a comparison must do it, since a map's
// capacity decides when it evicts.
func CapEntries(coll *object.Collection) {
	for _, m := range coll.Maps {
		switch m.Type {
		case maps.TypeHash, maps.TypeLRUHash, maps.TypePerCPUHash, maps.TypeLRUPerCPUHash:
			if m.MaxEntries > maxEntriesCap && m.Flags&0x1 == 0 { // not BPF_F_NO_PREALLOC
				m.MaxEntries = maxEntriesCap
			}
		}
	}
}
