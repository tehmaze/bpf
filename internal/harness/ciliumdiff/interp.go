package ciliumdiff

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/object"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// fixedClock is the time of the interpreter's run, in nanoseconds. The
// kernel's clock cannot be fixed, so fields derived from it are compared
// relative to each side's clock (see [Mask]).
const fixedClock = 1_000_000_000_000

// targetBTF is the BTF that CO-RE relocations of the objects resolve against:
// the file named by CILIUM_DIFF_BTF, or else the running kernel's.
var targetBTF = sync.OnceValue(func() *btf.Spec {
	path := os.Getenv("CILIUM_DIFF_BTF")
	if path == "" {
		path = btf.KernelPath
	}
	spec, err := btf.LoadFile(path)
	if err != nil {
		return nil
	}
	return spec
})

// objectOptions are the options that read an object of Cilium's kind.
func objectOptions() []object.Option {
	opts := []object.Option{object.WithSectionPrefixes(), object.WithCPUs(1)}
	if t := targetBTF(); t != nil {
		opts = append(opts, object.WithTargetBTF(t))
	}
	return opts
}

// ErrObject marks a step whose object could not be loaded into the
// interpreter.
var ErrObject = errors.New("ciliumdiff: object not loaded")

// TraceFunc is told about the lookups, updates and deletes that the
// programs of the interpreter make on a map: the step, the object, the
// operation, the map, the key, and whether it found or did the thing. Only
// hash, LRU hash and LPM maps are traced.
type TraceFunc func(step, object, op, name string, key []byte, ok bool)

// Interp is one object loaded into the interpreter.
type Interp struct {
	// Coll is the object, with the variables of the plan applied.
	Coll *object.Collection

	// Maps are the runtime maps by name.
	Maps map[string]maps.Map

	// Skipped lists the tail call programs that could not be loaded into the
	// interpreter and are missing from their arrays.
	Skipped []error

	name     string
	plan     *Plan
	vms      map[string]*ebpf.VM
	slots    []maps.Map
	prandom  int
	step     *string
	traceFn  TraceFunc
	typesVal Types
}

// InterpWorld is a plan loaded into the interpreter: one [Interp] per
// object, sharing the state that the plan carries between them.
type InterpWorld struct {
	// Plan is the plan.
	Plan *Plan

	// Objects are the loaded objects by name.
	Objects map[string]*Interp

	// Failed lists the objects that could not be loaded, with the reason;
	// a step of such an object fails with [ErrObject].
	Failed map[string]error

	carry map[string]*MapDump
	step  string
}

// NewInterpWorld loads every object of the plan from dir, applies its
// variables, creates and fills its maps, and puts the tail call programs in
// their arrays. trace may be nil.
func NewInterpWorld(dir string, p *Plan, trace TraceFunc) (*InterpWorld, error) {
	w := &InterpWorld{Plan: p, Objects: map[string]*Interp{}, Failed: map[string]error{}, carry: map[string]*MapDump{}}
	for i := range p.Objects {
		o := &p.Objects[i]
		in, err := newInterp(filepath.Join(dir, o.File), p, o, &w.step, trace)
		if err != nil {
			w.Failed[o.Name] = fmt.Errorf("ciliumdiff: object %s: %w", o.Name, err)
			continue
		}
		w.Objects[o.Name] = in
	}
	return w, nil
}

// Types returns the BTF types of the maps of an object.
func (w *InterpWorld) Types(object string) Types {
	if in := w.Objects[object]; in != nil {
		return in.typesVal
	}
	return Types{}
}

// Run runs step i: it brings the shared maps of the step's object up to date
// with the previous steps, runs the program, and keeps the shared maps for
// the next step.
func (w *InterpWorld) Run(i int) (*Result, error) {
	st := w.Plan.Steps[i]
	in, ok := w.Objects[st.Object]
	if err := w.Failed[st.Object]; err != nil {
		return nil, fmt.Errorf("%w: %w", ErrObject, err)
	}
	if !ok {
		return nil, fmt.Errorf("ciliumdiff: step %q: no object %q", st.Name, st.Object)
	}
	w.step = st.Name
	for _, name := range w.Plan.Carry {
		if d := w.carry[name]; d != nil && in.Maps[name] != nil {
			if err := in.replace(name, d); err != nil {
				return nil, err
			}
		}
	}
	res, err := in.run(st)
	if err != nil {
		return nil, fmt.Errorf("ciliumdiff: step %q: %w", st.Name, err)
	}
	for _, name := range w.Plan.Carry {
		if d := res.After[name]; d != nil {
			w.carry[name] = d
		}
	}
	return res, nil
}

func newInterp(path string, p *Plan, o *Object, step *string, trace TraceFunc) (*Interp, error) {
	coll, err := object.LoadFile(path, objectOptions()...)
	if err != nil {
		return nil, err
	}
	CapEntries(coll)
	if err := p.applyConfig(coll, o); err != nil {
		return nil, err
	}
	in := &Interp{Coll: coll, name: o.Name, plan: p, Maps: map[string]maps.Map{}, vms: map[string]*ebpf.VM{},
		step: step, traceFn: trace, typesVal: typesOf(coll)}
	ms, err := coll.NewMaps()
	if err != nil {
		// Maps that no program of the plan uses may fail; report the rest.
		var missing []string
		for i := range coll.Maps {
			if ms[i] == nil {
				missing = append(missing, coll.Maps[i].Name)
			}
		}
		if len(missing) > 0 {
			return nil, fmt.Errorf("maps not created: %s: %w", strings.Join(missing, ", "), err)
		}
	}
	in.slots = ms
	for i, m := range ms {
		if m != nil {
			in.Maps[coll.Maps[i].Name] = m
		}
	}
	if trace != nil {
		// The program sees the traced maps; the fills and the dumps use the
		// maps themselves.
		in.slots = make([]maps.Map, len(ms))
		for i, m := range ms {
			switch {
			case m == nil:
			case !traceable(coll.Maps[i]):
				in.slots[i] = m
			default:
				in.slots[i] = &tracedMap{Map: m, name: coll.Maps[i].Name, fn: func(op, name string, key []byte, ok bool) {
					trace(*step, o.Name, op, name, key, ok)
				}}
			}
		}
	}
	for _, f := range p.fills(coll, o) {
		key, value, err := encodeFill(coll, f)
		if err != nil {
			return nil, err
		}
		if err := in.Maps[f.Map].Update(key, value, maps.UpdateAny); err != nil {
			return nil, fmt.Errorf("fill %s: %w", f.Map, err)
		}
	}
	tails, err := Tails(coll)
	if err != nil {
		return nil, err
	}
	arrays := slices.Clone(tails)
	for _, sl := range p.slots(coll, o) {
		arrays = append(arrays, Tail{Program: sl.Program, Map: sl.Map, Index: sl.Index})
	}
	for _, t := range arrays {
		if slices.Contains(p.Refused[o.Name], t.Program) {
			continue
		}
		pa, ok := in.Maps[t.Map].(*maps.ProgArray)
		if !ok {
			return nil, fmt.Errorf("tail %s: map %s is not a program array", t.Program, t.Map)
		}
		vm, err := in.vm(t.Program)
		if err != nil {
			if p := coll.Program(t.Program); p != nil && p.Err != nil {
				// A program the interpreter cannot load (CO-RE against
				// a kernel BTF it was not given) is left out of its
				// array: reaching it is a missed tail call.
				in.Skipped = append(in.Skipped, err)
				continue
			}
			return nil, err
		}
		if err := pa.Set(t.Index, vm); err != nil {
			return nil, fmt.Errorf("tail %s: %w", t.Program, err)
		}
	}
	for _, e := range p.entries(o.Name) {
		if _, err := in.vm(e); err != nil {
			return nil, err
		}
	}
	return in, nil
}

func entryErr(p *object.Program) error {
	if p == nil {
		return errors.New("no such program")
	}
	return p.Err
}

// vm returns the VM of the named program, making it on first use.
func (in *Interp) vm(name string) (*ebpf.VM, error) {
	if vm := in.vms[name]; vm != nil {
		return vm, nil
	}
	p := in.Coll.Program(name)
	if p == nil || p.Instructions == nil {
		return nil, fmt.Errorf("no runnable program %q: %w", name, entryErr(p))
	}
	ex := make([]ebpf.Extern, len(in.Coll.Externs))
	for i, x := range in.Coll.Externs {
		ex[i] = x.Extern
	}
	hs := ebpf.DefaultHelpers(
		ebpf.WithClock(func() uint64 { return fixedClock }),
		ebpf.WithRand(func() uint32 { in.prandom++; return 0 }),
	)
	vm, err := ebpf.New(p.Instructions,
		ebpf.WithMaps(in.slots...), ebpf.WithExterns(ex),
		ebpf.WithKernel(in.plan.Kernel), ebpf.WithProgramType(p.Type), ebpf.WithHelpers(hs))
	if err != nil {
		return nil, fmt.Errorf("program %s: %w", name, err)
	}
	in.vms[name] = vm
	return vm, nil
}

// run runs one step.
func (in *Interp) run(st Step) (*Result, error) {
	vm, err := in.vm(st.Entry)
	if err != nil {
		return nil, err
	}
	typ := in.Coll.Program(st.Entry).Type
	res := &Result{Before: in.Dump(), Now: [2]uint64{fixedClock / 1e9, fixedClock / 1e9}}
	env := &ctx.Env{Now: func() uint64 { return fixedClock }, CPUs: 1}
	before := in.prandom
	switch typ {
	case progs.TypeXDP:
		x := ctx.NewXDP(st.Frame)
		x.Kernel = in.plan.Kernel
		ret, err := vm.RunContext(x, env)
		if err != nil {
			return nil, fmt.Errorf("interpreter: %w", err)
		}
		res.Ret, res.DataOut = uint32(ret), append([]byte(nil), x.Output()...)
	default:
		s := ctx.NewSKB(typ, st.Frame)
		s.Kernel = in.plan.Kernel
		s.Mark, s.Priority, s.TCIndex = st.Ctx.Mark, st.Ctx.Priority, st.Ctx.TCIndex
		s.CB = st.Ctx.CB
		ret, err := vm.RunContext(s, env)
		if err != nil {
			return nil, fmt.Errorf("interpreter: %w", err)
		}
		res.Ret, res.DataOut = uint32(ret), append([]byte(nil), s.Data()...)
		res.Ctx = CtxOut{Mark: s.Mark, QueueMapping: s.QueueMapping, Priority: s.Priority, TCIndex: s.TCIndex, CB: s.CB, Tstamp: s.Tstamp}
		res.Redirect = s.Redirect
		res.Tunnel = s.Tunnel
	}
	res.Prandom = in.prandom - before
	res.After = in.Dump()
	return res, nil
}

// replace makes the contents of a map those of d.
func (in *Interp) replace(name string, d *MapDump) error {
	m := in.Maps[name]
	if d.PerCPU {
		return fmt.Errorf("ciliumdiff: carrying the per-CPU map %s is not supported", name)
	}
	want := map[string]bool{}
	for _, e := range d.Entries {
		want[string(e.Key)] = true
	}
	for _, k := range mapKeys(m) {
		if !want[string(k)] {
			if err := m.Delete(k); err != nil {
				return fmt.Errorf("ciliumdiff: carrying %s: %w", name, err)
			}
		}
	}
	for _, e := range d.Entries {
		if err := m.Update(e.Key, e.Values[0], maps.UpdateAny); err != nil {
			return fmt.Errorf("ciliumdiff: carrying %s: %w", name, err)
		}
	}
	return nil
}

// Dump lists the contents of every map whose type can be listed.
func (in *Interp) Dump() Dump {
	d := Dump{}
	for _, spec := range in.Coll.Maps {
		m := in.Maps[spec.Name]
		if m == nil || !dumpable(spec.Type) {
			continue
		}
		md := &MapDump{Name: spec.Name, PerCPU: perCPU(spec.Type)}
		for _, key := range mapKeys(m) {
			var vals [][]byte
			if md.PerCPU {
				vals = splitCPUs(lookupAll(m, key), spec.ValueSize)
			} else if v := m.Lookup(key); v != nil {
				vals = [][]byte{append([]byte(nil), v...)}
			}
			if len(vals) == 0 {
				continue
			}
			md.Entries = append(md.Entries, Entry{Key: append([]byte(nil), key...), Values: vals})
		}
		d[spec.Name] = md
	}
	d.Sort()
	return d
}

// mapKeys lists the keys of a map of a dumpable type.
func mapKeys(m maps.Map) [][]byte {
	switch x := m.(type) {
	case interface{ Keys() [][]byte }:
		return x.Keys()
	}
	if a, ok := m.(*maps.Array); ok {
		var keys [][]byte
		for k := range a.All() {
			keys = append(keys, append([]byte(nil), k...))
		}
		return keys
	}
	if a, ok := m.(*maps.PerCPUArray); ok {
		var keys [][]byte
		for k := range a.All() {
			keys = append(keys, append([]byte(nil), k...))
		}
		return keys
	}
	return nil
}

func lookupAll(m maps.Map, key []byte) []byte {
	if x, ok := m.(interface{ LookupAll(key []byte) []byte }); ok {
		return x.LookupAll(key)
	}
	return nil
}

// tracedMap reports the lookups, updates and deletes that programs make.
type tracedMap struct {
	maps.Map
	name string
	fn   func(op, name string, key []byte, ok bool)
}

func (t *tracedMap) Lookup(key []byte) []byte {
	v := t.Map.Lookup(key)
	t.fn("lookup", t.name, key, v != nil)
	return v
}

func (t *tracedMap) Update(key, value []byte, flags uint64) error {
	err := t.Map.Update(key, value, flags)
	t.fn("update", t.name, key, err == nil)
	return err
}

func (t *tracedMap) Delete(key []byte) error {
	err := t.Map.Delete(key)
	t.fn("delete", t.name, key, err == nil)
	return err
}

// traceable says whether a map is wrapped for tracing: only the types whose
// helpers go through the Map interface alone. The others (program arrays,
// per-CPU maps, maps of maps, global data) are handed to the program as they
// are.
func traceable(s *object.MapSpec) bool {
	switch s.Type {
	case maps.TypeHash, maps.TypeLRUHash, maps.TypeLPMTrie:
		return !s.Internal
	}
	return false
}
