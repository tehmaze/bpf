package bpfpolicy

import (
	"errors"
	"fmt"
	"slices"

	"github.com/tehmaze/bpf"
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

// lsmProgram is the program the sensor attaches to the LSM hook of the generic
// LSM core object; the others are reached through its tail call array.
const lsmProgram = "generic_lsm_event"

// lsmOutput is the program of the output object of the generic LSM sensor. It
// is not in the tail call array: the sensor attaches it to the same hook,
// after the core program, and it sends the event the core program prepared.
const lsmOutput = "generic_lsm_output"

// uprobeProgram is the program the sensor attaches to the uprobe of the generic
// uprobe object; the others are reached through its tail call array. The
// object is one kprobe-type program set, with no output program of its own.
const uprobeProgram = "generic_uprobe_event"

// The programs that carry out an Override action: the sensor attaches the
// kprobe one to system calls, which the kernel lets a kprobe override, and
// the fmod_ret one to the other functions.
const (
	overrideKprobe = "generic_kprobe_override"
	overrideFmod   = "generic_fmodret_override"
)

// fmodRetKernel is the first kernel with fmod_ret tracing programs; on a target
// before it the sensor loads no fmod_ret override, so neither do we.
var fmodRetKernel = bpf.KernelVersion{Major: 5, Minor: 5}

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

	// progType is the program type of the object: kprobe, tracepoint or
	// LSM.
	progType progs.Type

	// lsmHook is the name of the LSM hook of an LSM machine, such as
	// "file_open", empty for the others.
	lsmHook string

	// output is the machine of the output object of an LSM machine, which has
	// its own constants but shares the maps, and outputVM its program.
	output   *Machine
	outputVM *ebpf.VM

	// target is the BTF of the kernel the machine models, which has the
	// prototypes of the LSM hooks.
	target *btf.Spec

	// format is the record layout of the tracepoint of a tracepoint
	// machine, nil for the others.
	format *ctx.Format

	// overKprobe and overFmod are the programs that carry out an override.
	overKprobe, overFmod *ebpf.VM
	cpus                 int
	ksyms                ebpf.Option

	// names is where the next name of a dentry goes.
	names uint64

	// hooks are the hooks the machine is made for, from [WithHooks].
	hooks []*Hook

	// sets are the binary sets of the followChildren selectors loaded so
	// far.
	sets binarySets

	// features are the feature bits of the programs, those of all hooks; the
	// sensor keeps one mask for all hooks of a program.
	features uint32

	// kernel is the release the programs are checked and run against; the
	// zero value, the default, is the newest kernel the model knows.
	kernel bpf.KernelVersion

	// rewrite transforms each program's instructions before the interpreter
	// builds it; nil, the default, leaves them unchanged.
	rewrite Rewrite
}

// Option configures a [Machine] at construction. The constructors apply the
// options in order, after the defaults and before the object is loaded.
type Option func(*Machine)

// WithKernel sets the kernel release the machine's programs are checked and
// run against, passed through to the programs as [ebpf.WithKernel]: the model
// gates features and follows per-release behaviour by that release rather than
// the newest kernel. The zero value, the default, restricts nothing.
func WithKernel(v bpf.KernelVersion) Option {
	return func(m *Machine) { m.kernel = v }
}

// WithHooks names the hooks that [Machine.LoadAt] and [Machine.LoadReturnAt]
// will put in the machine. The programs read the features the hooks need from
// their read-only data, which is frozen once the maps are made, so the machine
// has to know them before: loading a hook that needs a feature none of these
// has is an error. A return machine takes the hooks of its entry machine.
func WithHooks(hooks ...*Hook) Option {
	return func(m *Machine) { m.hooks = hooks }
}

// Rewrite transforms the instructions of the program named prog, as read from
// the object, and returns the instructions the interpreter builds and runs.
type Rewrite func(prog string, insns []ebpf.Instruction) ([]ebpf.Instruction, error)

// WithInstructions sets a [Rewrite] the Machine calls for every program it
// loads, after the object is read and before the interpreter builds it. The
// zero value, the default, runs each program's instructions unchanged.
func WithInstructions(fn Rewrite) Option {
	return func(m *Machine) { m.rewrite = fn }
}

// NewMachine loads the generic kprobe object at path against the BTF of the
// target kernel, makes its maps and links the programs of the tail call
// array. Tetragon links the cel_expr_* functions in at load time; stub
// bodies that match nothing stand in for them. The machine has room for the
// configuration of one hook.
func NewMachine(path string, target *btf.Spec, opts ...Option) (*Machine, error) {
	return NewMultiMachine(path, target, 1, opts...)
}

// NewMultiMachine is NewMachine for the kprobe-multi object of a policy with
// hooks kprobes. The sensor loads one program set for all of them: the
// configuration and the selector buffer have one entry per hook, which the
// programs find by the attach cookie, the index of the hook; the maps of the
// matchBinaries filters and the other filter maps are shared. [Machine.LoadAt]
// fills the entry of one hook and [Call.Hook] says which hook a call enters.
func NewMultiMachine(path string, target *btf.Spec, hooks int, opts ...Option) (*Machine, error) {
	return newMachine(path, target, hooks, entryProgram, nil, opts...)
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
func NewReturnMachine(path string, target *btf.Spec, hooks int, entry *Machine, opts ...Option) (*Machine, error) {
	shared := map[string]maps.Map{}
	for _, name := range sharedMaps {
		if i, ok := entry.byName[name]; ok {
			shared[name] = entry.maps[i]
		}
	}
	// A return probe runs on the same kernel as its entry and over the same
	// instructions, for the same hooks; default to those of the entry, which
	// explicit options still override.
	opts = append([]Option{WithKernel(entry.kernel), WithInstructions(entry.rewrite), WithHooks(entry.hooks...)}, opts...)
	m, err := newMachine(path, target, hooks, returnProgram, shared, opts...)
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
func NewTracepointMachine(path string, target *btf.Spec, format *ctx.Format, opts ...Option) (*Machine, error) {
	m, err := newMachine(path, target, 1, tracepointProgram, nil, opts...)
	if err != nil {
		return nil, err
	}
	m.format = format
	return m, nil
}

// NewUprobeMachine loads the generic uprobe object at path against the BTF of
// the target kernel and makes its maps. The sensor loads one object for each
// uprobe of a policy, so the machine has room for the configuration of one
// hook. The programs are of the kprobe type and get the registers of the
// user space caller; a run enters the entry program, which reaches the others
// through the tail call array.
func NewUprobeMachine(path string, target *btf.Spec, opts ...Option) (*Machine, error) {
	return newMachine(path, target, 1, uprobeProgram, nil, opts...)
}

// NewLSMMachine loads the generic LSM objects, the core one at corePath and
// the output one at outputPath, against the BTF of the target kernel, for the
// LSM hook called hook, such as "file_open", and makes their maps. The sensor
// loads one pair of objects for each hook of a policy, so the machine has room
// for the configuration of one hook. The two objects share their maps, as the
// sensor makes them; the output program runs after the core program, on the
// same hook, as it does in the kernel.
func NewLSMMachine(corePath, outputPath string, target *btf.Spec, hook string, opts ...Option) (*Machine, error) {
	m, err := newMachine(corePath, target, 1, lsmProgram, nil, opts...)
	if err != nil {
		return nil, err
	}
	m.lsmHook, m.target = hook, target
	if err := m.loadOutput(outputPath, target); err != nil {
		return nil, err
	}
	return m, nil
}

// loadOutput loads the output object of an LSM machine over the maps of the
// core object.
func (m *Machine) loadOutput(path string, target *btf.Spec) error {
	// The maps both objects have are shared, but for the global data, which
	// each object has of its own.
	probe, err := loadObject(path, target, nil)
	if err != nil {
		return err
	}
	all := m.Collection.MapsByName(m.maps)
	shared := map[string]maps.Map{}
	for _, s := range probe.Maps {
		if x, ok := all[s.Name]; ok && !s.Internal {
			shared[s.Name] = x
		}
	}
	c, err := loadObject(path, target, shared)
	if err != nil {
		return err
	}
	if err := m.rewriteObject(c); err != nil {
		return err
	}
	if err := setFeatures(c, m.features); err != nil {
		return err
	}
	tune(c, 1)
	ksyms, err := c.KernelKsyms(m.Kernel)
	if err != nil {
		return err
	}
	ms, err := c.NewMaps(m.optionsOf(c, ksyms, nil, progs.TypeLSM)...)
	if err != nil {
		return fmt.Errorf("output maps: %w", err)
	}
	out := &Machine{Collection: c, byName: map[string]int{}, maps: ms}
	for i, s := range c.Maps {
		out.byName[s.Name] = i
	}
	m.output = out
	m.outputVM, err = out.program(lsmOutput, m.optionsOf(c, ksyms, ms, progs.TypeLSM), map[string]*ebpf.VM{})
	return err
}

// loadObject loads the object at path with stand-ins for the functions the
// sensor links in.
func loadObject(path string, target *btf.Spec, shared map[string]maps.Map) (*object.Collection, error) {
	stubs := map[string][]ebpf.Instruction{}
	for i := range 8 {
		stubs[fmt.Sprintf("cel_expr_%d", i)] = []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}
	}
	return object.LoadFile(path, object.WithTargetBTF(target), object.WithFuncs(stubs), object.WithCPUs(modelCPUs), object.WithSharedMaps(shared))
}

// tune sizes the maps of an object as the sensor does when it loads it, with
// room for the configuration of hooks hooks.
func tune(c *object.Collection, hooks int) {
	for _, s := range c.Maps {
		switch s.Name {
		case "execve_map":
			// The sensor sizes the execve map when it loads the object; a
			// run needs the entries of the process and of its ancestors.
			s.MaxEntries = 16
		case "config_map", "filter_map":
			// So does it size the maps that hold an entry per hook.
			s.MaxEntries = uint32(max(hooks, 1)) //nolint:gosec // a small count.
		}
		// The kernel (5.10 and later) lets the inner maps of a map of maps
		// differ in size when the template says so, which the sensor relies
		// on: the filter maps have a size of their own for each filter.
		if s.Inner != nil {
			s.Inner.Flags |= maps.FlagInnerMap
		}
	}
}

// setFeatures sets the feature mask, a constant of the programs of the object,
// as the loader does. The maps must not be made yet.
//
// The other constants keep their values: the unrolled loops stand in for the
// iterator kfuncs, events go to the ring buffer, and the options that add
// environment variables, parent binaries and debug output stay off.
func setFeatures(c *object.Collection, mask uint32) error {
	v, err := c.Variable("FEATURE_MASK")
	if err != nil {
		return err
	}
	return v.Set(mask)
}

func newMachine(path string, target *btf.Spec, hooks int, entry string, shared map[string]maps.Map, opts ...Option) (*Machine, error) {
	c, err := loadObject(path, target, shared)
	if err != nil {
		return nil, err
	}
	m := &Machine{Collection: c, Kernel: ctx.NewKernel(target), byName: map[string]int{}, cpus: modelCPUs, names: nameBase, progType: progs.TypeKprobe}
	for _, opt := range opts {
		opt(m)
	}
	if err := m.rewriteObject(c); err != nil {
		return nil, err
	}
	switch entry {
	case tracepointProgram:
		m.progType = progs.TypeTracepoint
	case lsmProgram:
		m.progType = progs.TypeLSM
	}
	for _, h := range m.hooks {
		if entry == returnProgram {
			m.features |= h.ReturnFeatures
		} else {
			m.features |= h.Features
		}
	}
	if err := setFeatures(c, m.features); err != nil {
		return nil, err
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

	tune(c, hooks)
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
	if err := m.attachEvents(); err != nil {
		return nil, err
	}

	vmOpts := m.options(m.progType)
	vms := map[string]*ebpf.VM{}
	if m.entry, err = m.program(entry, vmOpts, vms); err != nil {
		return nil, err
	}
	if entry != entryProgram {
		return m, nil
	}
	if m.overKprobe, err = m.program(overrideKprobe, vmOpts, vms); err != nil {
		return nil, err
	}
	if m.kernel.IsZero() || m.kernel.AtLeast(fmodRetKernel) {
		if m.overFmod, err = m.program(overrideFmod, m.options(progs.TypeTracing), vms); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func (m *Machine) options(t progs.Type) []ebpf.Option {
	return m.optionsOf(m.Collection, m.ksyms, m.maps, t)
}

// optionsOf is the options of the programs of the object c, whose maps are ms.
func (m *Machine) optionsOf(c *object.Collection, ksyms ebpf.Option, ms []maps.Map, t progs.Type) []ebpf.Option {
	var ex []ebpf.Extern
	for _, x := range c.Externs {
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
		ksyms,
		ebpf.WithProgramType(t),
		ebpf.WithInstructionLimit(50_000_000),
	}
	if !m.kernel.IsZero() {
		opts = append(opts, ebpf.WithKernel(m.kernel))
	}
	if ms != nil {
		opts = append(opts, ebpf.WithMaps(ms...))
	}
	return opts
}

// rewriteObject applies the machine's instruction rewrite to every loadable
// program of the collection, on a cloned slice, before the maps are made. The
// tail-call slots are validated inside NewMaps, so the rewrite has to reach
// the collection's own programs, not only those [Machine.program] loads.
func (m *Machine) rewriteObject(c *object.Collection) error {
	if m.rewrite == nil {
		return nil
	}
	for _, p := range c.Programs {
		if p.Err != nil {
			continue
		}
		insns, err := m.rewrite(p.Name, slices.Clone(p.Instructions))
		if err != nil {
			return fmt.Errorf("program %q: rewrite: %w", p.Name, err)
		}
		if len(insns) != len(p.Instructions) {
			// A rewrite can drop subprograms from the end, as for a kernel
			// before 5.10. Their func_info goes with them: ebpf.New refuses
			// a record past the end of the program.
			var slots int
			for _, ins := range insns {
				slots += ins.Slots()
			}
			p.FuncInfo = slices.DeleteFunc(slices.Clone(p.FuncInfo), func(f btf.FuncInfo) bool {
				return int(f.InsnOff) >= slots
			})
			p.Subprograms = nil
		}
		p.Instructions = insns
	}
	return nil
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
