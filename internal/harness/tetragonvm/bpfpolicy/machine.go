package bpfpolicy

import (
	"errors"
	"fmt"
	"slices"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/object"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// entryProgram is the program the sensor attaches to the hooked function; the
// others are reached through the tail call array.
const entryProgram = "generic_kprobe_event"

// returnProgram is the entry point of the return probe object.
const returnProgram = "generic_retkprobe_event"

// tracepointProgram is the entry point of the generic tracepoint object, which
// the sensor attaches to the tracepoint; the others are reached through its
// tail call array.
const tracepointProgram = "generic_tracepoint_event"

// The programs that carry out an Override action: the sensor attaches the
// kprobe one to system calls, which the kernel lets a kprobe override, and
// the fmod_ret one to the other functions.
const (
	overrideKprobe = "generic_kprobe_override"
	overrideFmod   = "generic_fmodret_override"
)

// modelCPUs is the number of CPUs of the modelled machine. The per-CPU maps,
// the scratch heap of the programs among them, have one slot for each, which
// [Call.CPU] picks.
const modelCPUs = 2

// Machine is a generic kprobe object with its maps, ready to run.
type Machine struct {
	// Collection is the object as loaded.
	Collection *object.Collection

	// Kernel is the modelled kernel memory the programs read.
	Kernel *ctx.Kernel

	// Return is the machine of the return probes of the hooks that have
	// one, nil without; see [NewReturnMachine].
	Return *Machine

	maps   []maps.Map
	byName map[string]int
	entry  *ebpf.VM

	// progType is the program type of the object: kprobe, or tracepoint.
	progType progs.Type

	// format is the record layout of the tracepoint of a tracepoint
	// machine, nil for the others.
	format *ctx.Format

	// overKprobe and overFmod are the programs that carry out an override.
	overKprobe, overFmod *ebpf.VM
	cpus                 int
	ksyms                ebpf.Option

	// names is where the next name of a dentry goes.
	names uint64

	// features are the feature bits of the hooks loaded so far; the sensor
	// keeps one mask for all hooks of a program.
	features uint32
}

// NewMachine loads the generic kprobe object at path against the BTF of the
// target kernel, makes its maps and links the programs of the tail call
// array. Tetragon links the cel_expr_* functions in at load time; stub
// bodies that match nothing stand in for them. The machine has room for the
// configuration of one hook.
func NewMachine(path string, target *btf.Spec) (*Machine, error) {
	return NewMultiMachine(path, target, 1)
}

// NewMultiMachine is NewMachine for the kprobe-multi object of a policy with
// hooks kprobes. The sensor loads one program set for all of them: the
// configuration and the selector buffer have one entry per hook, which the
// programs find by the attach cookie, the index of the hook; the maps of the
// matchBinaries filters and the other filter maps are shared. [Machine.LoadAt]
// fills the entry of one hook and [Call.Hook] says which hook a call enters.
func NewMultiMachine(path string, target *btf.Spec, hooks int) (*Machine, error) {
	return newMachine(path, target, hooks, entryProgram, nil)
}

// sharedMaps are the maps the sensor creates once, as sensor maps, and loads
// into the entry and the return object alike (pkg/sensors/tracing,
// createGenericKprobeSensor and createMultiKprobeSensor): the retprobe map
// holds what an entry stored for its return, keyed by the thread; the call
// heap is the scratch space of both; the socket tracker follows sockets from
// the entry to the return. The other maps (configuration, filters, tail
// calls) are per object.
var sharedMaps = []string{"retprobe_map", "process_call_heap", "socktrack_map"}

// NewReturnMachine loads the object of the return probes of a policy, the
// generic retkprobe one or its kprobe-multi variant, with room for the
// configuration of hooks return probes, and attaches it to entry as
// [Machine.Return]. The sensor loads it next to the entry object and shares
// the maps of sharedMaps between them: the machines, and the programs of
// their tail call arrays, use the same map objects, so that any number of
// calls can be between an entry and its return. [Machine.LoadReturnAt] fills
// the machine.
func NewReturnMachine(path string, target *btf.Spec, hooks int, entry *Machine) (*Machine, error) {
	shared := map[string]maps.Map{}
	for _, name := range sharedMaps {
		if i, ok := entry.byName[name]; ok {
			shared[name] = entry.maps[i]
		}
	}
	m, err := newMachine(path, target, hooks, returnProgram, shared)
	if err != nil {
		return nil, err
	}
	entry.Return = m
	return m, nil
}

// NewTracepointMachine loads the generic tracepoint object at path against the
// BTF of the target kernel, for the tracepoint whose record has the layout
// format, and makes its maps. The sensor loads one object for each tracepoint
// of a policy, so the machine has room for the configuration of one hook.
func NewTracepointMachine(path string, target *btf.Spec, format *ctx.Format) (*Machine, error) {
	m, err := newMachine(path, target, 1, tracepointProgram, nil)
	if err != nil {
		return nil, err
	}
	m.format = format
	return m, nil
}

func newMachine(path string, target *btf.Spec, hooks int, entry string, shared map[string]maps.Map) (*Machine, error) {
	stubs := map[string][]ebpf.Instruction{}
	for i := range 8 {
		stubs[fmt.Sprintf("cel_expr_%d", i)] = []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}
	}
	c, err := object.LoadFile(path, object.WithTargetBTF(target), object.WithFuncs(stubs), object.WithCPUs(modelCPUs), object.WithSharedMaps(shared))
	if err != nil {
		return nil, err
	}
	m := &Machine{Collection: c, Kernel: ctx.NewKernel(target), byName: map[string]int{}, cpus: modelCPUs, names: nameBase, progType: progs.TypeKprobe}
	if entry == tracepointProgram {
		m.progType = progs.TypeTracepoint
	}
	for i, s := range c.Maps {
		m.byName[s.Name] = i
	}
	m.Kernel.PerCPU(m.cpus)
	ksyms, err := c.KernelKsyms(m.Kernel)
	if err != nil {
		return nil, err
	}
	m.ksyms = ksyms

	// The sensor sizes the execve map when it loads the object; a run needs
	// the entries of the process and of its ancestors.
	c.Maps[m.byName["execve_map"]].MaxEntries = 16
	// So does it size the maps that hold an entry per hook.
	for _, name := range []string{"config_map", "filter_map"} {
		c.Maps[m.byName[name]].MaxEntries = uint32(max(hooks, 1)) //nolint:gosec // a small count.
	}
	// The kernel (5.10 and later) lets the inner maps of a map of maps differ
	// in size when the template says so, which the sensor relies on: the
	// filter maps have a size of their own for each filter.
	for _, s := range c.Maps {
		if s.Inner != nil {
			s.Inner.Flags |= maps.FlagInnerMap
		}
	}
	ms, mapsErr := c.NewMaps(m.options(m.progType)...)
	for i, x := range ms {
		if x == nil {
			return nil, fmt.Errorf("map %q was not created: %w", c.Maps[i].Name, mapsErr)
		}
	}
	if mapsErr != nil {
		return nil, fmt.Errorf("tail call slots: %w", mapsErr)
	}
	m.maps = ms

	opts := m.options(m.progType)
	vms := map[string]*ebpf.VM{}
	if m.entry, err = m.program(entry, opts, vms); err != nil {
		return nil, err
	}
	if entry != entryProgram {
		return m, nil
	}
	if m.overKprobe, err = m.program(overrideKprobe, opts, vms); err != nil {
		return nil, err
	}
	if m.overFmod, err = m.program(overrideFmod, m.options(progs.TypeTracing), vms); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *Machine) options(t progs.Type) []ebpf.Option {
	var ex []ebpf.Extern
	for _, x := range m.Collection.Externs {
		ex = append(ex, x.Extern)
	}
	// An instruction that a CO-RE relocation poisoned calls this helper.
	// The kernel the objects are checked against may lack what such a
	// relocation asks for (the pre-5.x layouts of a namespace, say); a run
	// that gets there fails instead of going on.
	helpers := ebpf.DefaultHelpers()
	helpers.Register(object.PoisonHelper, func(*ebpf.Call) (uint64, error) {
		return 0, errors.New("reached an instruction poisoned by an unresolved CO-RE relocation")
	})
	opts := []ebpf.Option{
		ebpf.WithHelpers(helpers),
		ebpf.WithExterns(ex),
		ebpf.WithKfuncs(ebpf.DefaultKfuncs()),
		m.ksyms,
		ebpf.WithProgramType(t),
		ebpf.WithInstructionLimit(50_000_000),
	}
	if m.maps != nil {
		opts = append(opts, ebpf.WithMaps(m.maps...))
	}
	return opts
}

func (m *Machine) program(name string, opts []ebpf.Option, cache map[string]*ebpf.VM) (*ebpf.VM, error) {
	if vm, ok := cache[name]; ok {
		return vm, nil
	}
	p := m.Collection.Program(name)
	if p == nil {
		return nil, fmt.Errorf("no program %q", name)
	}
	if p.Err != nil {
		return nil, fmt.Errorf("program %q: %w", name, p.Err)
	}
	vm, err := ebpf.New(slices.Clone(p.Instructions), opts...)
	if err != nil {
		return nil, fmt.Errorf("program %q: %w", name, err)
	}
	cache[name] = vm
	return vm, nil
}

// Map returns the map called name, or nil.
func (m *Machine) Map(name string) maps.Map {
	i, ok := m.byName[name]
	if !ok {
		return nil
	}
	return m.maps[i]
}

// MapSpec returns the definition of the map called name, or nil.
func (m *Machine) MapSpec(name string) *object.MapSpec {
	i, ok := m.byName[name]
	if !ok {
		return nil
	}
	return m.Collection.Maps[i]
}
