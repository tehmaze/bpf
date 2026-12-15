// Package seccomp builds, compiles and decompiles seccomp filter policies.
//
// A [Policy] is a default action plus per-syscall [Rule]s with argument
// conditions, for one or more architectures. [Policy.Compile] turns it into
// classic BPF that the kernel (and [github.com/tehmaze/bpf.VM] in seccomp
// mode) accepts; [Decompile] recovers a Policy from such a program. Policies
// can also be read from and written to OCI runtime-spec and Docker profile
// JSON.
package seccomp

import "github.com/tehmaze/bpf"

// Action is a filter verdict: a SECCOMP_RET_* action in the high 16 bits
// and its data (errno, trace message) in the low 16 bits.
type Action uint32

// Actions, ordered as the kernel ranks them when several filters disagree
// (most restrictive first).
const (
	ActKillProcess Action = Action(bpf.SeccompRetKillProcess)
	ActKillThread  Action = Action(bpf.SeccompRetKillThread)
	ActTrap        Action = Action(bpf.SeccompRetTrap)
	ActErrnoBase   Action = Action(bpf.SeccompRetErrno) // use ActErrno
	ActNotify      Action = Action(bpf.SeccompRetUserNotif)
	ActTraceBase   Action = Action(bpf.SeccompRetTrace) // use ActTrace
	ActLog         Action = Action(bpf.SeccompRetLog)
	ActAllow       Action = Action(bpf.SeccompRetAllow)
)

// ActErrno returns the action that fails the call with errno.
func ActErrno(errno uint16) Action { return ActErrnoBase | Action(errno) }

// ActTrace returns the action that notifies a ptrace tracer with msg.
func ActTrace(msg uint16) Action { return ActTraceBase | Action(msg) }

// Op is an argument comparison operator. Values match libseccomp's
// enum scmp_compare.
type Op uint8

// Comparison operators. Comparisons are unsigned. On 64-bit ABIs they use
// the full 64-bit argument. On 32-bit ABIs (ArchI386, ArchARM and ArchX32,
// matching libseccomp) only the low 32 bits of the argument are compared,
// and Value and ValueTwo are truncated to their low 32 bits. For
// OpMaskedEqual, ValueTwo is ANDed with the mask before comparing.
const (
	OpNotEqual     Op = 1 // arg != Value
	OpLessThan     Op = 2 // arg <  Value
	OpLessEqual    Op = 3 // arg <= Value
	OpEqual        Op = 4 // arg == Value
	OpGreaterEqual Op = 5 // arg >= Value
	OpGreaterThan  Op = 6 // arg >  Value
	OpMaskedEqual  Op = 7 // arg & Value == ValueTwo
)

// Cond is one condition on a system call argument.
type Cond struct {
	Arg      uint8 // argument index, 0..5
	Op       Op
	Value    uint64
	ValueTwo uint64 // datum for OpMaskedEqual; unused otherwise
}

// Rule applies Action to a system call when all of Conds hold (an empty
// Conds always holds). When several rules match the same call, the most
// restrictive action wins, in the order of the Act* constants.
type Rule struct {
	Syscall string
	Action  Action
	Conds   []Cond
}

// Policy is a complete seccomp filter policy.
type Policy struct {
	// DefaultAction applies to calls no rule matches.
	DefaultAction Action

	// BadArchAction applies to calls from an architecture not in Arches.
	// The zero value is ActKillThread, libseccomp's default (SCMP_ACT_KILL).
	BadArchAction Action

	// Arches lists the ABIs the filter accepts. Syscall names a rule uses
	// are resolved per architecture; a name unknown on an architecture is
	// skipped there.
	Arches []Arch

	// Rules are the syscall rules. Their order does not matter.
	Rules []Rule
}
