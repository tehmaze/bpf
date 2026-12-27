package object

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// Errors reported per program in [Program.Err] and per map in [MapSpec.Err];
// test with [errors.Is].
var (
	// ErrCORE marks a program with CO-RE relocations when no target BTF was
	// given ([WithTargetBTF]), or with a relocation that cannot be applied:
	// an ambiguous or invalid one, a value that does not fit the
	// instruction, an instruction that no longer holds the value the object's
	// BTF gives, or a field whose width changes in a way a load cannot
	// follow. A relocation with no match in the target is not an error: its
	// instruction is poisoned.
	ErrCORE = errors.New("object: CO-RE relocation")

	// ErrKfunc marks a call to a kernel function (kfunc) that cannot be
	// expressed as an [Extern]. A normal kfunc call is not an error: it is
	// recorded in [Collection.Externs].
	ErrKfunc = errors.New("object: kfunc call")

	// ErrKsym marks a reference to a kernel symbol (a __ksym extern) that
	// cannot be expressed as an [Extern], such as a load with an addend. A
	// normal ksym reference is not an error: it is recorded in
	// [Collection.Externs].
	ErrKsym = errors.New("object: ksym reference")

	// ErrKconfig marks a reference to a .kconfig extern.
	ErrKconfig = errors.New("object: kconfig extern")

	// ErrUnresolvedFunc marks a call to a global function that the object
	// declares but does not define, and that [WithFuncs] does not supply.
	// The error names the function. A kfunc is not such a function: it is
	// recorded in [Collection.Externs].
	ErrUnresolvedFunc = errors.New("object: unresolved function")

	// ErrUnsupportedReloc marks a relocation of a type or shape that the
	// reader does not handle.
	ErrUnsupportedReloc = errors.New("object: unsupported relocation")

	// ErrUnsupportedMap marks a map definition that the reader does not
	// handle; programs that use the map carry it too.
	ErrUnsupportedMap = errors.New("object: unsupported map definition")

	// ErrUnknownSection marks a program in a section whose name gives no
	// program type. [Program.Type] is then [progs.TypeUnspec].
	ErrUnknownSection = errors.New("object: unknown section name")
)

// Collection is the content of one BPF ELF object: its programs, linked and
// relocated, and its maps.
type Collection struct {
	// Programs are the loadable programs, the functions outside ".text",
	// ordered by section and offset.
	Programs []*Program

	// Maps are the map definitions: legacy "maps" first, then BTF ".maps",
	// then the global data maps (.data, .rodata, .bss and their suffixed
	// variants), then jump tables. A map's index here is what the
	// instructions of [Program.Instructions] carry in Imm, with source
	// [ebpf.PseudoMapFD] or [ebpf.PseudoMapValue].
	Maps []*MapSpec

	// BTF is the object's own BTF, or nil when it has none. As libbpf does,
	// [Load] sets the linkage of a subprogram's FUNC to [btf.LinkageStatic]
	// when its symbol is global or weak and of hidden or internal
	// visibility, so that a verifier checks it as part of its caller.
	// [btf.Spec.Raw] keeps the linkage the object declares.
	BTF *btf.Spec

	// License is the content of the "license" section, without the
	// trailing NUL; empty when there is none.
	License string

	// KernelVersion is the content of the "version" section, or 0.
	KernelVersion uint32

	// Externs are the kfuncs and ksyms that the programs refer to, in order
	// of first reference. See [Extern] for how instructions refer to them.
	Externs []*Extern

	// ByteOrder is the byte order of the object (bpfel or bpfeb).
	ByteOrder binary.ByteOrder

	// cpus is the CPU count of the maps, from [WithCPUs]; 0 for the host's.
	cpus int

	// vmOpts are the options of every VM, from [WithVMOptions].
	vmOpts []ebpf.Option

	// shared are the maps of [WithSharedMaps], by name.
	shared map[string]maps.Map

	// vars are the global variables, see [Collection.Variables].
	vars []*VariableSpec
}

// Program is one loadable program of an object.
type Program struct {
	// Name is the function's symbol name.
	Name string

	// Section is the ELF section that holds the function, such as
	// "kprobe/sys_execve" or "xdp".
	Section string

	// Type and AttachType are derived from Section with the naming rules
	// that libbpf documents (SEC("xdp"), SEC("kprobe/..."), SEC("tp/...")
	// and so on).
	Type       progs.Type
	AttachType progs.AttachType

	// AttachTo is the part of Section after the prefix that names the
	// attach point, such as "sys_execve" for "kprobe/sys_execve" or
	// "syscalls/sys_enter_openat" for "tracepoint/syscalls/sys_enter_openat";
	// empty when the section names none.
	AttachTo string

	// Sleepable is set for the sleepable section variants (".s" suffix).
	Sleepable bool

	// NoAutoload is set for a section name with a leading "?", such as
	// SEC("?tc"): libbpf then does not load the program unless asked to.
	// The rest of the name decides the type as usual.
	NoAutoload bool

	// Instructions is the runnable program, ready for [ebpf.New]: the
	// function's body with map, global data and CO-RE relocations applied,
	// followed by a copy of every subprogram it calls, transitively and once
	// each, with call and function-address immediates pointing at the
	// copies. It is nil when Err is non-nil, except for Err that is only
	// [ErrUnknownSection].
	Instructions []ebpf.Instruction

	// Raw is the function's own body as compiled, with no relocation
	// applied.
	Raw []ebpf.Instruction

	// Subprograms are the names of the appended functions, in order. A
	// caller that changes Instructions keeps this list in step with them.
	Subprograms []string

	// Maps are the indices into [Collection.Maps] that Instructions refer
	// to, sorted.
	Maps []int

	// Externs are the indices into [Collection.Externs] that Instructions
	// refer to, sorted.
	Externs []int

	// FuncInfo are the func_info records of Instructions, InsnOff in
	// instruction slots; empty without .BTF.ext. A caller that changes
	// Instructions moves these records with them: [Collection.NewVM] passes
	// them to [ebpf.New], which fails when a record no longer falls on the
	// start of an instruction.
	FuncInfo []btf.FuncInfo

	// Lines is the line information of Instructions; empty without
	// .BTF.ext.
	Lines btf.LineTable

	// CORE are the fixups applied to Instructions, by instruction slot, for
	// explanation and tests; empty without CO-RE relocations.
	CORE []COREApplied

	// Err is nil, or the reasons the program cannot run: an errors.Join of
	// wrapped Err* values of this package, including those of the
	// subprograms it calls. [ErrUnknownSection] alone does not stop the
	// program from running: its Type is [progs.TypeUnspec] and Instructions
	// is set.
	Err error

	// core are the CO-RE relocation records of the program and of its
	// appended subprograms, by slot of Instructions.
	core []coreReloc

	// linked is the linked program of a program whose only fatal-free
	// problem is ErrCORE: what Instructions becomes once the relocations
	// are applied.
	linked []ebpf.Instruction
}

// COREApplied is one CO-RE fixup as applied to a program.
type COREApplied struct {
	// Insn is the instruction slot in [Program.Instructions].
	Insn int

	// Fixup is the outcome of the relocation.
	Fixup btf.COREFixup
}

// MapSpec is a map definition: a legacy struct bpf_map_def, a BTF-defined
// map, a global data section or a jump table.
type MapSpec struct {
	Name       string
	Type       maps.Type
	KeySize    uint32
	ValueSize  uint32
	MaxEntries uint32
	Flags      uint32

	// MapExtra is the map_extra attribute (bloom filters, arenas).
	MapExtra uint64

	// Pinning is the BTF map's pinning attribute (0 none, 1 by name).
	Pinning uint32

	// Key and Value are the BTF types of key and value, 0 when unknown.
	// For a global data map Value is the section's DATASEC and Key is 0,
	// which is what libbpf creates such a map with.
	Key, Value uint32

	// Internal marks a global data map: an array of one entry whose value is
	// the section, named after the section (".data", ".rodata.str1.1").
	Internal bool

	// ReadOnly marks a map frozen after initialisation: .rodata and jump
	// tables.
	ReadOnly bool

	// Init is the initial value of key 0 of an Internal map: the section's
	// bytes, or zeros for .bss. For an arena ([maps.TypeArena]) it is the
	// object's __arena global variables (the ".addr_space.1" section),
	// which belong at InitOffset in the arena's memory.
	Init []byte

	// InitOffset is where Init starts in an arena: libbpf puts the globals
	// in the last pages of the arena (counted in 4 KiB pages), and the
	// instructions that refer to them carry this offset plus the variable's.
	// It is 0 for other maps.
	InitOffset uint64

	// Inner is the template of the maps inside a map-in-map; nil otherwise.
	Inner *MapSpec

	// Slots are the initial entries of a program array or map-in-map.
	Slots []MapSlot

	// JumpTable holds the targets, as instruction slots of the owning
	// program, of a jump table map ([maps.TypeInsnArray]); Owner names that
	// program.
	JumpTable []uint32
	Owner     string

	// Err is non-nil when the definition could not be interpreted.
	Err error
}

// MapSlot is an initial entry of a program array or a map-in-map.
type MapSlot struct {
	// Index is the key of the entry.
	Index uint32

	// Map is the index in [Collection.Maps] of the inner map, or -1.
	Map int

	// Program is the name of the program for a program array, or empty.
	Program string
}

// Option configures [Load].
type Option func(*config)

type config struct {
	target *btf.Spec
	funcs  map[string][]ebpf.Instruction
	cpus   int
	vmOpts []ebpf.Option
	shared map[string]maps.Map

	sectionPrefixes bool
}

// WithSectionPrefixes types a program whose section name the table of
// libbpf does not know, but that starts with the name of a section without
// an attach point, as that section: "tc/entry" and "tc/tail" become
// [progs.TypeSchedCLS], "xdp/entry" [progs.TypeXDP]. It is how cilium/ebpf
// reads section names, and what loaders such as Cilium's, which name their
// own sections, rely on. Without it, as with libbpf, such a program has
// [progs.TypeUnspec] and carries [ErrUnknownSection].
func WithSectionPrefixes() Option {
	return func(c *config) { c.sectionPrefixes = true }
}

// WithVMOptions gives opts to every VM that the collection makes: the one
// [Collection.NewVM] returns and the VMs of the programs that
// [Collection.NewMaps] and NewVM put in program arrays, so that a tail call
// lands in a program bound the same way as its caller. Use it for the
// options that hold for the whole object, such as [ebpf.WithKfuncs],
// [ebpf.WithKsyms] or [ebpf.WithHelpers]; the options of a NewVM or NewMaps
// call come after them and win where they conflict. Repeated uses add up.
func WithVMOptions(opts ...ebpf.Option) Option {
	return func(c *config) { c.vmOpts = append(c.vmOpts, opts...) }
}

// WithCPUs sets the CPU count of the maps that [Collection.NewMaps] and
// [Collection.NewVM] create: the slots of per-CPU maps, the LRU lists of the
// LRU maps, and the size of a perf event array declared without one. Zero,
// the default, uses the CPU count of the host.
func WithCPUs(n int) Option {
	return func(c *config) { c.cpus = max(n, 0) }
}

// WithFuncs supplies the bodies of global BPF functions that the object
// declares without defining, such as the functions a loader links in at load
// time. A call to an undefined global function (one that is not a __ksym
// kfunc) is linked to the body supplied under its name: the body is appended
// to each program that calls it, once per program, like any subprogram, and
// the name is listed in [Program.Subprograms]. Without a body the program
// carries [ErrUnresolvedFunc].
//
// A body is self-contained and is used as given. A call in it with source
// [ebpf.CallPseudo] has an immediate relative to the call, so it can reach
// other instructions of the same body only. A body cannot call another
// supplied function or a kfunc, refer to maps or ksyms, or be CO-RE
// relocated. The slices are copied.
//
// A body is a static function. When the object's BTF declares a FUNC under
// the body's name, that FUNC's Linkage in [Collection.BTF] is set to
// [btf.LinkageStatic] and the body gets a [Program.FuncInfo] record of it, so
// a verifier checks the body as part of its caller. [btf.Spec.Raw] keeps the
// linkage the object declares. Subprograms that a body reaches by its own
// calls get no record, and no body has [Program.Lines] entries.
func WithFuncs(funcs map[string][]ebpf.Instruction) Option {
	return func(c *config) {
		c.funcs = make(map[string][]ebpf.Instruction, len(funcs))
		for name, insns := range funcs {
			c.funcs[name] = slices.Clone(insns)
		}
	}
}

// WithTargetBTF resolves CO-RE relocations against target, such as the
// result of [btf.LoadFile] on a kernel's vmlinux or [btf.LoadKernel].
// Without it a program with CO-RE relocations carries [ErrCORE].
func WithTargetBTF(target *btf.Spec) Option {
	return func(c *config) { c.target = target }
}

// Program returns the program named name, or nil.
func (c *Collection) Program(name string) *Program {
	for _, p := range c.Programs {
		if p.Name == name {
			return p
		}
	}
	return nil
}

// Map returns the map named name, or nil.
func (c *Collection) Map(name string) *MapSpec {
	for _, m := range c.Maps {
		if m.Name == name {
			return m
		}
	}
	return nil
}

// NewMaps creates a runtime map for every map of the collection, in
// [Collection.Maps] order, with global data maps holding their initial
// contents, those of .rodata frozen (see [maps.Array.Freeze]; set a variable
// with [VariableSpec.Set] before), program arrays holding the programs of their initializers and
// maps of maps holding the inner maps of theirs. The result is meant for
// [ebpf.WithMaps]. A map whose type or definition ebpf/maps cannot create is
// nil in the result and reported, wrapping [ErrUnsupportedMap], in the
// joined error; the other maps are still created.
//
// A map of maps is created from its [MapSpec.Inner] template, which exists
// only as a template: no map is made for it. The inner maps of its slots are
// the entries of the result that [MapSlot.Map] names, so a map that is both
// declared on its own and put in a slot is one map, and the result still has
// one entry per map of the collection. Task storage maps need nothing from
// the host: programs reach them by task pointer. Per-CPU maps have one slot per
// CPU, as many as [WithCPUs] gave, or the CPU count of the host.
//
// The programs in program arrays are VMs made with [ebpf.New] over the
// returned maps, with the options of [WithVMOptions] followed by opts: the
// same options a program that tail-calls them gets from [Collection.NewVM].
// A program that cannot be made, such as one with a strong kfunc or ksym that
// the options do not bind, is reported and its slot stays empty.
func (c *Collection) NewMaps(opts ...ebpf.Option) ([]maps.Map, error) {
	ms, errs := c.newMaps(c.vmOptions(opts))
	return ms, errors.Join(append(errs, c.unknownShared())...)
}

// NewVM is shorthand for NewMaps followed by [ebpf.New] on the program named
// name, with the maps and the options of [WithVMOptions] prepended to opts,
// which the VMs of program array slots get too. The prepended options also
// give the program's type, when its section names one, with
// [ebpf.WithProgramType], and then also its attach type, attach point,
// sleepable flag, license, BTF and func_info with [ebpf.WithLoadInfo], for
// the verifier of [ebpf.WithVerifier]. A program with poisoned CO-RE
// relocations also gets the default helpers plus [PoisonHelper], which fails
// the run with the reason of the relocations; an [ebpf.WithHelpers] in opts
// replaces that set, and the interpreter then refuses the program. It fails
// with [Collection.Externs] bound through [ebpf.WithExterns]; the caller
// supplies what they resolve to, with [ebpf.WithKfuncs] and
// [ebpf.WithKsyms]. A strong kfunc or ksym that the caller does not supply
// makes [ebpf.New] fail with [ebpf.ErrUnknownKfunc] or
// [ebpf.ErrUnresolvedKsym]; a weak one stays unresolved (a ksym reads 0). It
// fails if the program does not exist or cannot run, or if a map it uses
// cannot be created; problems with maps it does not use are ignored.
func (c *Collection) NewVM(name string, opts ...ebpf.Option) (*ebpf.VM, error) {
	p := c.Program(name)
	if p == nil {
		return nil, fmt.Errorf("object: no program %q", name)
	}
	if p.Instructions == nil {
		return nil, fmt.Errorf("object: program %q cannot run: %w", name, p.Err)
	}
	opts = c.vmOptions(opts)
	ms, mapsErr := c.newMaps(opts)
	for _, mi := range p.Maps {
		if ms[mi] == nil {
			return nil, fmt.Errorf("object: program %q uses map %q: %w", name, c.Maps[mi].Name, mapsErr[mi])
		}
	}
	return ebpf.New(p.Instructions, append(c.options(p, ms), opts...)...)
}

// vmOptions returns the options of [WithVMOptions] followed by opts.
func (c *Collection) vmOptions(opts []ebpf.Option) []ebpf.Option {
	if len(c.vmOpts) == 0 {
		return opts
	}
	return append(append([]ebpf.Option(nil), c.vmOpts...), opts...)
}

// poisoned returns the CO-RE fixups of p that have no match in the target.
func (p *Program) poisoned() []COREApplied {
	var out []COREApplied
	for _, a := range p.CORE {
		if a.Fixup.Poison {
			out = append(out, a)
		}
	}
	return out
}

// poisonHelpers returns the default helpers plus [PoisonHelper], which fails
// the run with the reasons of the poisoned relocations of the program. The
// interpreter rejects an unknown helper when it compiles the program, before
// it could tell which relocation is at fault; registering the helper lets
// the program run until it reaches a poisoned instruction.
func poisonHelpers(name string, poison []COREApplied) *ebpf.HelperSet {
	hs := ebpf.DefaultHelpers()
	hs.Register(PoisonHelper, func(*ebpf.Call) (uint64, error) {
		var errs []error
		for _, a := range poison {
			errs = append(errs, fmt.Errorf("slot %d: %w", a.Insn, a.Fixup.Err()))
		}
		return 0, fmt.Errorf("object: %s reached an instruction poisoned by an unresolved CO-RE relocation: %w", name, errors.Join(errs...))
	})
	return hs
}

// externOption binds the externs of the collection, in index order, which is
// what the immediates of their sites index.
func (c *Collection) externOption() ebpf.Option {
	ex := make([]ebpf.Extern, len(c.Externs))
	for i, x := range c.Externs {
		ex[i] = x.Extern
	}
	return ebpf.WithExterns(ex)
}

// bpfFSleepable is BPF_F_SLEEPABLE, the prog_flags bit of a sleepable
// program.
const bpfFSleepable = 1 << 4

// options returns the options that bind p to its maps and externs, that
// tell the verifier its type and load information, and that let a poisoned
// CO-RE relocation fail the run.
func (c *Collection) options(p *Program, ms []maps.Map) []ebpf.Option {
	pre := []ebpf.Option{ebpf.WithMaps(ms...), c.externOption()}
	if p.Type != progs.TypeUnspec {
		pre = append(pre, ebpf.WithProgramType(p.Type), ebpf.WithLoadInfo(c.loadInfo(p)))
	}
	if poison := p.poisoned(); len(poison) > 0 {
		pre = append(pre, ebpf.WithHelpers(poisonHelpers(p.Name, poison)))
	}
	return pre
}

// loadInfo is the load information of p: what libbpf would pass to
// BPF_PROG_LOAD for it. The license is the license section as it is, empty
// when the object has none.
func (c *Collection) loadInfo(p *Program) ebpf.LoadInfo {
	li := ebpf.LoadInfo{AttachType: p.AttachType, AttachTo: p.AttachTo, License: c.License}
	if p.Sleepable {
		li.Flags |= bpfFSleepable
	}
	if c.BTF != nil && len(p.FuncInfo) > 0 {
		li.BTF, li.FuncInfo = c.BTF, p.FuncInfo
	}
	return li
}
