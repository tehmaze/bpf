package ciliumdiff

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/object"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// Interp is an object loaded into the interpreter for one scenario.
type Interp struct {
	// Coll is the object, with the scenario's variables applied.
	Coll *object.Collection

	// Maps are the runtime maps by name.
	Maps map[string]maps.Map

	sc    *Scenario
	vm    *ebpf.VM
	slots []maps.Map
	tails []Tail
	ty    Types
}

// fixedClock is the time of the interpreter's run, in nanoseconds: the
// kernel's cannot be fixed, so every field derived from it is masked.
const fixedClock = 1_000_000_000_000

// objectOptions are the options that read an object of Cilium's kind.
func objectOptions() []object.Option {
	return []object.Option{object.WithSectionPrefixes(), object.WithCPUs(1)}
}

// NewInterp loads the object at path, sets the scenario's variables, creates
// its maps, fills them, puts the tail call programs in their prog arrays and
// builds the VM of the entry program.
func NewInterp(path string, sc *Scenario) (*Interp, error) {
	coll, err := object.LoadFile(path, objectOptions()...)
	if err != nil {
		return nil, err
	}
	CapEntries(coll)
	if err := sc.Config.Apply(coll); err != nil {
		return nil, err
	}
	in := &Interp{Coll: coll, sc: sc, Maps: map[string]maps.Map{}, ty: typesOf(coll)}
	entry := coll.Program(sc.Entry)
	if entry == nil || entry.Instructions == nil {
		return nil, fmt.Errorf("ciliumdiff: no runnable program %q: %w", sc.Entry, entryErr(entry))
	}
	ms, err := coll.NewMaps()
	if err != nil {
		// Maps the programs do not use may fail; the ones they use are
		// checked below.
		var missing []string
		for _, i := range allMaps(coll) {
			if ms[i] == nil {
				missing = append(missing, coll.Maps[i].Name)
			}
		}
		if len(missing) > 0 {
			return nil, fmt.Errorf("ciliumdiff: maps not created: %s: %w", strings.Join(missing, ", "), err)
		}
	}
	in.slots = ms
	for i, m := range ms {
		if m != nil {
			in.Maps[coll.Maps[i].Name] = m
		}
	}
	if sc.Trace != nil {
		// The program sees the traced maps; the fills and the dumps use the
		// maps themselves.
		in.slots = make([]maps.Map, len(ms))
		for i, m := range ms {
			if m != nil && !traceable(coll.Maps[i]) {
				in.slots[i] = m
			} else if m != nil {
				in.slots[i] = &tracedMap{Map: m, name: coll.Maps[i].Name, fn: sc.Trace}
			}
		}
	}
	for _, f := range sc.Fills {
		key, value, err := encodeFill(coll, f)
		if err != nil {
			return nil, err
		}
		if err := in.Maps[f.Map].Update(key, value, maps.UpdateAny); err != nil {
			return nil, fmt.Errorf("ciliumdiff: fill %s: %w", f.Map, err)
		}
	}
	if in.tails, err = Tails(coll); err != nil {
		return nil, err
	}
	opts := in.vmOptions()
	progs := slices.Clone(in.tails)
	for _, sl := range sc.Slots {
		progs = append(progs, Tail{Program: sl.Program, Map: sl.Map, Index: sl.Index})
	}
	vms := map[string]*ebpf.VM{}
	for _, t := range progs {
		pa, ok := in.Maps[t.Map].(*maps.ProgArray)
		if !ok {
			return nil, fmt.Errorf("ciliumdiff: tail %s: map %s is not a program array", t.Program, t.Map)
		}
		vm := vms[t.Program]
		if vm == nil {
			p := coll.Program(t.Program)
			if p == nil || p.Instructions == nil {
				return nil, fmt.Errorf("ciliumdiff: tail %s: %w", t.Program, entryErr(p))
			}
			if vm, err = ebpf.New(p.Instructions, in.options(p, opts)...); err != nil {
				return nil, fmt.Errorf("ciliumdiff: tail %s: %w", t.Program, err)
			}
			vms[t.Program] = vm
		}
		if err := pa.Set(t.Index, vm); err != nil {
			return nil, fmt.Errorf("ciliumdiff: tail %s: %w", t.Program, err)
		}
	}
	if in.vm, err = ebpf.New(entry.Instructions, in.options(entry, opts)...); err != nil {
		return nil, fmt.Errorf("ciliumdiff: %s: %w", sc.Entry, err)
	}
	return in, nil
}

func entryErr(p *object.Program) error {
	if p == nil {
		return errors.New("no such program")
	}
	return p.Err
}

func allMaps(c *object.Collection) []int {
	out := make([]int, len(c.Maps))
	for i := range out {
		out[i] = i
	}
	return out
}

// vmOptions are the options of every VM of the run.
func (in *Interp) vmOptions() []ebpf.Option {
	hs := ebpf.DefaultHelpers(ebpf.WithClock(func() uint64 { return fixedClock }))
	return []ebpf.Option{
		ebpf.WithKernel(in.sc.Kernel),
		ebpf.WithProgramType(progs.TypeSchedCLS),
		ebpf.WithHelpers(hs),
	}
}

// options returns the options that bind a program to the maps and externs of
// the collection.
func (in *Interp) options(p *object.Program, opts []ebpf.Option) []ebpf.Option {
	ex := make([]ebpf.Extern, len(in.Coll.Externs))
	for i, x := range in.Coll.Externs {
		ex[i] = x.Extern
	}
	return append([]ebpf.Option{ebpf.WithMaps(in.slots...), ebpf.WithExterns(ex)}, opts...)
}

// Run runs the entry program once on the scenario's frame and returns what it
// did.
func (in *Interp) Run() (*Result, error) {
	res := &Result{Before: in.Dump()}
	s := ctx.NewSKB(progs.TypeSchedCLS, in.sc.Frame)
	s.Kernel = in.sc.Kernel
	s.Mark, s.Priority, s.TCIndex = in.sc.Ctx.Mark, in.sc.Ctx.Priority, in.sc.Ctx.TCIndex
	s.CB = in.sc.Ctx.CB
	env := &ctx.Env{Now: func() uint64 { return fixedClock }, CPUs: 1}
	ret, err := in.vm.RunContext(s, env)
	if err != nil {
		return nil, fmt.Errorf("ciliumdiff: interpreter: %w", err)
	}
	res.Ret = uint32(ret)
	res.DataOut = append([]byte(nil), s.Data()...)
	res.Ctx = CtxOut{Mark: s.Mark, QueueMapping: s.QueueMapping, Priority: s.Priority, TCIndex: s.TCIndex, CB: s.CB, Tstamp: s.Tstamp}
	res.After = in.Dump()
	res.Now = [2]uint64{fixedClock / 1e9, fixedClock / 1e9}
	res.Redirect = s.Redirect
	return res, nil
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
