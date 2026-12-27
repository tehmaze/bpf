package since

import "github.com/tehmaze/bpf"

// HelperCloneRedirect is the ID of bpf_clone_redirect.
const HelperCloneRedirect = 13

// MaxStack is the largest stack any release allows a frame: MAX_BPF_STACK_JIT
// of Linux 7.4.
const MaxStack = 2048

// minStack is MAX_BPF_STACK, the stack of the kernel's interpreter and of
// every program before Linux 7.4.
const minStack = 512

// StackBudget returns the stack a program may use, per frame and combined over
// a call chain, on release v (zero means the newest) and architecture arch,
// where the target's plain frame limit is stack. cloneRedirect says that the
// program calls bpf_clone_redirect somewhere.
//
// Linux 7.4 raised the limit for programs that a JIT of x86_64 or arm64
// compiles. The kernel's interpreter and offloaded programs keep
// MAX_BPF_STACK, and so does a program that calls bpf_clone_redirect, since
// that helper runs programs on top of its caller's frame. An empty arch
// counts as x86_64, and the target is taken to have the JIT on. A frame limit
// other than MAX_BPF_STACK is left as it is.
func StackBudget(v bpf.KernelVersion, arch string, stack int, cloneRedirect bool) int {
	large, ok := LimitAt("stack_jit", v)
	if !ok || stack != minStack || cloneRedirect {
		return stack
	}
	switch arch {
	case "", "x86_64", "aarch64":
		return int(large) //nolint:gosec // a few KB
	}
	return stack
}
