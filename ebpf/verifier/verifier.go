package verifier

import (
	"io"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/kernel"
)

// Program is a program as the kernel's BPF_PROG_LOAD sees it: the
// instructions after relocation, the program type and the maps that its
// LD_IMM64 instructions refer to.
type Program struct {
	// Instructions are the decoded instructions. Jump offsets count raw
	// 8-byte slots, as in package ebpf.
	Instructions []ebpf.Instruction

	// Type is the program type. It selects the context layout and the
	// helpers the program may call.
	Type progs.Type

	// AttachType is the expected attach type, 0 when the type has none.
	AttachType progs.AttachType

	// AttachTo names the kernel function that a tracing or LSM program
	// attaches to, as the part of its ELF section after the prefix does:
	// "bpf_fentry_test1" for fentry/bpf_fentry_test1, "file_open" for
	// lsm/file_open. Verify looks it up in the BTF that [WithKernelBTF]
	// gives.
	AttachTo string

	// Maps describes the maps. An LD_IMM64 with source register
	// PseudoMapFD or PseudoMapValue names Maps[Imm]; PseudoMapIdx and
	// PseudoMapIdxValue name them the same way.
	Maps []MapSpec

	// Externs are the kfuncs and ksyms the program references, as
	// [ebpf.WithExterns] takes them: a CALL with source [ebpf.CallKfunc]
	// names Externs[Imm]. The walk judges the calls of the kfuncs the
	// interpreter implements, from the release that added each one, and
	// leaves a program that calls any other kfunc unjudged.
	//
	// The walk looks up a typed per-CPU variable in the BTF of
	// [WithKernelBTF]. A weak one that this BTF does not have loads 0, so
	// the walk takes the branch for a kernel without the variable, also
	// where a module would provide it. The same holds for the address of a
	// weak kfunc, which a program tests before it calls the kfunc.
	Externs []ebpf.Extern

	// Lines maps instruction slots to source lines, sorted by Insn. It is
	// optional and only used to annotate an [*Error].
	Lines []LineInfo

	// BTF and FuncInfo describe the functions of the program, as the BTF
	// and func_info of BPF_PROG_LOAD do; FuncInfo's InsnOff counts slots.
	// They are optional. With them, a subprogram of global linkage is
	// checked on its own from the types of its arguments, as the kernel
	// does from Linux 5.6; without them every subprogram is checked as a
	// static one, in the state of each call.
	BTF      *btf.Spec
	FuncInfo []btf.FuncInfo

	// GPL reports a GPL-compatible licence, which gpl_only helpers need.
	GPL bool

	// Flags are the prog_flags of BPF_PROG_LOAD. Three of them matter:
	// [FlagStrictAlignment] makes the walk refuse a misaligned access on any
	// architecture, [FlagAnyAlignment] lets it accept one, and
	// [FlagSleepable] limits the program to the maps a sleeping program may
	// use.
	Flags uint32
}

// Program flags that change the verdict, from include/uapi/linux/bpf.h.
const (
	// FlagStrictAlignment is BPF_F_STRICT_ALIGNMENT.
	FlagStrictAlignment uint32 = 1 << 0

	// FlagAnyAlignment is BPF_F_ANY_ALIGNMENT.
	FlagAnyAlignment uint32 = 1 << 1

	// FlagSleepable is BPF_F_SLEEPABLE.
	FlagSleepable uint32 = 1 << 4
)

// MapSpec is what the verifier needs to know about a map.
type MapSpec struct {
	// Name is the map's name, for messages only.
	Name string

	// Type is the map type.
	Type maps.Type

	// KeySize, ValueSize and MaxEntries are the map's dimensions in bytes
	// and entries.
	KeySize    uint32
	ValueSize  uint32
	MaxEntries uint32

	// Flags are the map flags (BPF_F_RDONLY_PROG and so on).
	Flags uint32

	// Frozen marks a map that user space froze before the load, as loaders
	// do with .rodata. Value is then the value of its key 0, nil when not
	// known. A load at a constant offset from it gives a known scalar, and
	// string arguments of helpers point into it. Neither the program nor
	// anything else may change the bytes afterwards.
	Frozen bool
	Value  []byte

	// Inner is the template of the inner map of a map of maps.
	Inner *MapSpec

	// JumpTable holds the entries of a [maps.TypeInsnArray] map, each the
	// slot of an instruction of the program that uses the map. A gotox
	// jumps to one of them.
	JumpTable []uint32

	// HasSpinLock says that the value holds a struct bpf_spin_lock, which
	// the map's BTF places at SpinLockOff bytes into the value.
	HasSpinLock bool
	SpinLockOff uint32

	// HasTimer says that the value holds a struct bpf_timer, which the
	// map's BTF places at TimerOff bytes into the value.
	HasTimer bool
	TimerOff uint32

	// Kptrs are the kptr fields of the value, each 8 bytes wide, which the
	// map's BTF marks with a type tag such as kptr_untrusted. The walk uses
	// their offset, tag and struct name, and looks the struct up in the BTF
	// that [WithKernelBTF] gives.
	Kptrs []maps.KptrField
}

// LineInfo ties an instruction slot to a source line, from the BTF line
// info of an object.
type LineInfo struct {
	// Insn is the raw slot index of the first instruction of the line.
	Insn int

	// File, Line and Column locate the line; Text is the source text.
	File   string
	Line   int
	Column int
	Text   string
}

// Option configures [Verify].
type Option func(*config)

type config struct {
	features   *kernel.Set
	privileged bool
	complexity int
	log        io.Writer
	layout     *ctx.Layout
	helpers    HelperTable
	anyType    bool
	kernelBTF  *btf.Spec

	rel release

	// pruning tells when a path may end at a stored state, for tests.
	pruning pruneMode

	// stats, when set, receives the walk's work counts, for tests.
	stats *walkStats
}

// pruneMode is a way to compare states.
type pruneMode uint8

const (
	// pruneByUse leaves out the values that no safety check relied on.
	pruneByUse pruneMode = iota

	// pruneExact compares all values.
	pruneExact

	// pruneNever walks every path to its end.
	pruneNever
)

func newConfig(opts []Option) config {
	c := config{privileged: true}
	for _, o := range opts {
		o(&c)
	}
	c.rel = releaseFor(&c)
	if c.pruning != pruneByUse {
		// The older kernels follow some branches that cannot be taken. An
		// error found only there is not one of the program.
		c.rel.rangeBranch, c.rel.excludeEnds = true, true
	}
	return c
}

// WithFeatures makes Verify judge the program as a kernel with feature set
// fs would: its limits (complexity, stack, tail calls, call frames), its
// instruction set and the helpers it offers. A nil set means the newest
// kernel. A later WithFeatures or WithKernel replaces an earlier one.
func WithFeatures(fs *kernel.Set) Option {
	return func(c *config) { c.features = fs }
}

// WithKernel is WithFeatures with the feature set of mainline release v.
func WithKernel(v bpf.KernelVersion) Option {
	return WithFeatures(kernel.Mainline(v))
}

// WithKernelBTF gives the BTF of the kernel that loads the program, the
// vmlinux BTF of /sys/kernel/btf/vmlinux. Tracing and LSM programs take their
// context and return value from the function they attach to, which Verify
// finds in it; without it they are not judged.
func WithKernelBTF(spec *btf.Spec) Option {
	return func(c *config) { c.kernelBTF = spec }
}

// WithUnprivileged judges the program as a load without CAP_BPF and
// CAP_PERFMON would be judged. The default is a privileged load.
func WithUnprivileged() Option {
	return func(c *config) { c.privileged = false }
}

// WithComplexityLimit overrides the number of instructions the walk may
// process before it gives up, which otherwise comes from the feature set.
func WithComplexityLimit(n int) Option {
	return func(c *config) { c.complexity = n }
}

// WithLog writes a verifier log to w, one line per processed instruction
// with the register state, in the style of the kernel's log level 2.
func WithLog(w io.Writer) Option {
	return func(c *config) { c.log = w }
}

// WithContext replaces the context layout of the program type, which
// otherwise comes from [ctx.Lookup] and, for the program types that package
// does not describe yet, from the layouts built into this package.
func WithContext(l *ctx.Layout) Option {
	return func(c *config) { c.layout = l }
}

// WithHelpers replaces the table of helper prototypes.
func WithHelpers(t HelperTable) Option {
	return func(c *config) { c.helpers = t }
}

// Result describes an accepted program.
type Result struct {
	// Processed is the number of instructions the walk processed, the
	// kernel's "processed N insns".
	Processed int

	// States and PeakStates count the states the walk stored for pruning,
	// in total and at most at once.
	States     int
	PeakStates int

	// StackDepth is the stack depth of each subprogram in bytes, the main
	// program first.
	StackDepth []int

	// CtxSize is, for a syscall program, the smallest context buffer it
	// may run with: the end of the furthest context access on any path.
	// The kernel refuses a run with a shorter buffer. It is zero for the
	// other program types, whose context has a fixed size.
	CtxSize int
}

// Verify walks every path of p and checks that each instruction is safe on
// each of them, as the kernel's verifier does. It returns a [*Result] for a
// program the kernel would accept and an [*Error] for one it would reject.
//
// Verify judges the program types that [Supported] reports. For any other
// type it returns an error wrapping [ErrNotImplemented], even when package
// ctx describes the type's context.
func Verify(p *Program, opts ...Option) (*Result, error) {
	c := newConfig(opts)
	if !c.anyType {
		if err := checkSupported(p, &c); err != nil {
			return nil, err
		}
	}
	return verify(p, &c)
}
