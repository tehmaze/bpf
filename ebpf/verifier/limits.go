package verifier

import (
	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/internal/since"
	"github.com/tehmaze/bpf/kernel"
)

// Limits of the kernels that the feature set does not date, and bounds the
// walk puts on its own memory use.
const (
	// defaultComplexity is BPF_COMPLEXITY_LIMIT_INSNS of Linux 5.2 and later.
	defaultComplexity = 1_000_000

	// defaultStack is MAX_BPF_STACK, the stack of the interpreter and of
	// every program before Linux 7.4. See [config.stackBudget].
	defaultStack = 512

	// defaultFrames is MAX_CALL_FRAMES.
	defaultFrames = 8

	// defaultSubprogs is BPF_MAX_SUBPROGS.
	defaultSubprogs = 256

	// maxJmpSeq is BPF_COMPLEXITY_LIMIT_JMP_SEQ: the number of pending
	// branches the walk keeps.
	maxJmpSeq = 8192

	// maxVarOff is BPF_MAX_VAR_OFF: a variable pointer offset must stay
	// below it.
	maxVarOff = 1 << 29

	// maxVarSize is BPF_MAX_VAR_SIZ: a variable access size must stay below
	// it.
	maxVarSize = 1 << 29

	// maxStoredFrames caps the call frames in the states stored for pruning,
	// to bound memory: a frame takes about 5 KB, and about 10 KB with the
	// stack of Linux 7.4.
	maxStoredFrames = 50_000

	// sweepInterval is the least number of instructions processed between
	// two sweeps for room among the stored states.
	sweepInterval = 10_000

	// maxEndedPerInsn caps the states stored at one instruction whose paths
	// have all ended, to bound the time a pruning check takes.
	maxEndedPerInsn = 64

	// maxStatesPerInsn caps all states stored at one instruction. A loop
	// stores one that is still being explored for each iteration.
	maxStatesPerInsn = 2048
)

// limits are the numbers a walk is held to.
type limits struct {
	complexity int
	stack      int
	frames     int
	subprogs   int
}

// limits returns the limits of c: the explicit option, else the feature
// set, else the latest kernel's.
func (c *config) limits() limits {
	l := limits{complexity: defaultComplexity, stack: defaultStack, frames: defaultFrames, subprogs: defaultSubprogs}
	from := func(lim kernel.Limit, dst *int) {
		if v, st := c.features.Limit(lim); st == kernel.Present && v > 0 {
			*dst = int(v)
		}
	}
	from(kernel.LimitComplexity, &l.complexity)
	from(kernel.LimitStack, &l.stack)
	from(kernel.LimitCallFrames, &l.frames)
	from(kernel.LimitSubprogs, &l.subprogs)
	if c.complexity > 0 {
		l.complexity = c.complexity
	}
	return l
}

// helperCloneRedirect is the ID of bpf_clone_redirect.
const helperCloneRedirect = 13

// stackBudget returns the stack p may use, per frame and combined over a call
// chain, for a target whose frame limit is stack. Linux 7.4 raised it for
// programs that a JIT of x86_64 or arm64 compiles. The interpreter and
// offloaded programs keep MAX_BPF_STACK, and so does a program that calls
// bpf_clone_redirect anywhere, since that helper runs programs on top of its
// caller's frame. A set without an architecture, as [WithKernel] gives,
// counts as x86_64, and the target is taken to have the JIT on. A frame
// limit other than MAX_BPF_STACK is left as it is.
func (c *config) stackBudget(p *Program, stack int) int {
	large, ok := since.LimitAt("stack_jit", c.features.Kernel())
	if !ok || stack != defaultStack {
		return stack
	}
	switch c.features.Arch() {
	case "", "x86_64", "aarch64":
	default:
		return stack
	}
	for _, in := range p.Instructions {
		if in.Op == ebpf.OpCall && in.Src == ebpf.CallHelper && in.Imm == helperCloneRedirect {
			return stack
		}
	}
	return int(large) //nolint:gosec // a few KB
}

// boundedLoops reports whether the target kernel's verifier accepts
// back-edges, which it does from Linux 5.3 on. A feature set that measured
// the feature decides; otherwise the kernel version does, and a set with no
// version is the latest kernel.
func (c *config) boundedLoops() bool {
	switch c.features.ISA(kernel.ISABoundedLoops) {
	case kernel.Present:
		return true
	case kernel.Absent:
		return false
	}
	v := c.features.Kernel()
	return v.IsZero() || v.AtLeast(bpf.KernelVersion{Major: 5, Minor: 3})
}

// backEdgeAnySince is the first kernel whose control flow check accepts a
// back-edge of any kind. The older ones that have bounded loops accept it
// only as the target edge of a jump, so a loop that closes by falling
// through, as one does that is entered in the middle, is rejected.
var backEdgeAnySince = bpf.KernelVersion{Major: 6, Minor: 6}

// anyBackEdge reports whether the target kernel accepts back-edges of every
// kind.
func (c *config) anyBackEdge() bool {
	v := c.features.Kernel()
	return v.IsZero() || v.AtLeast(backEdgeAnySince)
}
