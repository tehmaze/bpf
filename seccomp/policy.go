package seccomp

// Action is a filter verdict: a SECCOMP_RET_* action in the high 16 bits
// and its data (errno, trace message) in the low 16 bits.
type Action uint32

// Masks of an [Action], as in <linux/seccomp.h>. They are typed Action so
// that they combine with an Action without conversions.
const (
	// RetActionFull masks the action of a return value, including the
	// kill-process bit (SECCOMP_RET_ACTION_FULL).
	RetActionFull Action = 0xffff0000

	// RetAction masks the action without the top bit (SECCOMP_RET_ACTION).
	RetAction Action = 0x7fff0000

	// RetData masks the data bits of a return value (SECCOMP_RET_DATA).
	RetData Action = 0x0000ffff
)

// Actions, ordered as the kernel ranks them when several filters disagree
// (most restrictive first).
const (
	// ActKillProcess kills the whole process (SECCOMP_RET_KILL_PROCESS).
	ActKillProcess Action = 0x80000000

	// ActKillThread kills the calling thread (SECCOMP_RET_KILL_THREAD, also
	// SECCOMP_RET_KILL).
	ActKillThread Action = 0

	// ActTrap sends SIGSYS to the caller (SECCOMP_RET_TRAP).
	ActTrap Action = 0x00030000

	// ActErrnoBase fails the call with the errno in the data bits
	// (SECCOMP_RET_ERRNO); use [ActErrno].
	ActErrnoBase Action = 0x00050000

	// ActNotify asks a user-space supervisor (SECCOMP_RET_USER_NOTIF).
	ActNotify Action = 0x7fc00000

	// ActTraceBase notifies a tracer (SECCOMP_RET_TRACE); use [ActTrace].
	ActTraceBase Action = 0x7ff00000

	// ActLog allows the call and logs it (SECCOMP_RET_LOG).
	ActLog Action = 0x7ffc0000

	// ActAllow allows the call (SECCOMP_RET_ALLOW).
	ActAllow Action = 0x7fff0000
)

// Kind returns the action bits of a, without its data: a & [RetActionFull].
func (a Action) Kind() Action { return a & RetActionFull }

// Data returns the data bits of a, such as the errno of [ActErrno].
func (a Action) Data() uint16 { return uint16(a & RetData) }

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
// and Value and ValueTwo are truncated to their low 32 bits. [Cond.Width]
// asks for the same on a 64-bit ABI. For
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
//
// # Argument width
//
// The kernel passes most arguments as 32-bit ints (a socket family, a flag
// word, a file descriptor), and for them it ignores the upper 32 bits of the
// 64-bit register. A seccomp filter sees the whole register, so a condition
// that compares all 64 bits can be bypassed by setting a high bit the kernel
// then drops: with a deny rule for socket(AF_UNIX) written as Arg 0 OpEqual 1,
// the call socket(0x100000001, ...) is not denied, yet still creates an
// AF_UNIX socket.
//
// Width says how much of the argument a condition compares. Zero and 64
// compare all 64 bits on 64-bit ABIs, which is what libseccomp does; it has
// no notion of an argument width, and the way to ignore the high word with
// it is a masked equality with mask 0xffffffff. 32 compares only the low 32
// bits of the argument, on every ABI, and truncates Value and ValueTwo the
// same way. Use 32 for int and unsigned int arguments, in particular in
// deny rules. On the 32-bit ABIs ([ArchI386], [ArchARM], [ArchX32]) every
// condition compares only the low 32 bits already.
//
// [Policy.MarshalOCI] writes a width-32 [OpEqual] as SCMP_CMP_MASKED_EQ with
// mask 0xffffffff, and cuts the mask of a width-32 [OpMaskedEqual] to 32
// bits. The other operators have no such form and fail with
// [ErrNotRepresentable].
type Cond struct {
	Arg      uint8 // argument index, 0..5
	Op       Op
	Value    uint64
	ValueTwo uint64 // datum for OpMaskedEqual; unused otherwise

	// Width is the number of low bits of the argument the condition
	// compares: 0 or 64 (all 64 bits, the default) or 32.
	Width uint8
}

// Rule applies Action to a system call when all of Conds hold (an empty
// Conds always holds). When several rules match the same call, the most
// restrictive action wins, in the order of the Act* constants.
//
// On [ArchI386], libseccomp routes the socket calls (socket, bind, send and
// so on) through the socketcall multiplexer and the SysV IPC calls (semget,
// shmat and so on) through ipc. For these, libseccomp discards conditions on
// argument 0 and tests the others against the arguments of the multiplexer,
// where argument 1 is a pointer to the real arguments, so a conditional rule
// does not do what it says: an allow rule restricted to AF_UNIX allows every
// family, and a deny rule for AF_PACKET denies every socket call. By default
// [Policy.CompileWith] therefore rejects such rules with
// [ErrMultiplexedConds]; see [CompileOptions.Multiplexed]. Limit them to
// other architectures with Arches.
//
// A rule on ipc itself with a condition on args[0], such as args[0] == 23,
// compares the whole argument exactly, while a rule on the named call
// (shmget) matches the low 16 bits, as the kernel dispatches, so a call that
// sets version bits above them is still matched. Name the call, not ipc.
type Rule struct {
	// Syscall is the name of a system call, or of a group of them. A name
	// that starts with "@" is a group, spelled as in the policy language:
	// "@fd" is one of the built-in groups (see [Groups]) and
	// "@systemd:basic-io" one of systemd, from the newest release this
	// package knows (see [SystemdGroup] for a pinned one). "@call:mkdir" is a
	// call family (see [Families]): one call under all its names, mkdir and
	// mkdirat, with no conditions allowed. The rule then
	// stands for one rule per member, with the same Action, Conds and
	// Arches. A member an architecture does not have, such as dup2 on arm64,
	// is skipped there, and [UnresolvedError] does not apply to it. The
	// tables follow the version of this package, so a group can gain or lose
	// members on an upgrade. An unknown group is an error wrapping
	// [ErrUnknownGroup]. The indices that reports and errors give are those
	// of [Policy.Rules].
	Syscall string
	Action  Action
	Conds   []Cond

	// Arches limits the rule to these architectures, which must all be in
	// [Policy.Arches]. nil (or empty) means every architecture of the
	// policy. It lets one policy carry per-architecture values, such as a
	// flag constant that differs between ABIs, and scope a conditional rule
	// away from [ArchI386].
	//
	// ParseDocker leaves it nil. A later MarshalDocker would write it as
	// the "includes.arches" of a Docker profile entry.
	Arches []Arch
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

	// groups is set on the copy of a policy whose group rules were expanded.
	groups *groupMap
}
