package ebpf

import (
	"github.com/tehmaze/bpf/ebpf/ctx"
)

// Helper IDs of the return value helpers in helpers_retval.go.
const (
	// HelperGetRetval is bpf_get_retval().
	HelperGetRetval int32 = 186

	// HelperSetRetval is bpf_set_retval(retval).
	HelperSetRetval int32 = 187
)

func init() {
	registrars = append(registrars, registerRetvalHelpers)
	addProtos(
		HelperProto{ID: HelperGetRetval, Name: "get_retval"},
		HelperProto{ID: HelperSetRetval, Name: "set_retval", Args: [5]ArgKind{ArgAnything}},
	)
}

// registerRetvalHelpers installs the helpers of the hook return value into a
// default set (Linux 5.18). They are for the cgroup program types: cgroup
// sock, sock_addr, sockopt, sysctl and device, and cgroup LSM; the kernel
// refuses them in cgroup skb (measured on 6.1 to 7.3) and in sched_cls.
//
//	186 bpf_get_retval  [ctx.Env.Retval] ([ctx.Sockopt.Retval] in a getsockopt
//	                    program, where the kernel makes the field and the
//	                    helpers one value) as a sign-extended 32-bit number:
//	                    0 until a program sets it, and what the hook
//	                    reported before the run if the host set it
//	187 bpf_set_retval  stores the low 32 bits of r1 in [ctx.Env.Retval]
//	                    and returns 0
//
// The kernel does not check the value at run time; the verifier of a cgroup
// LSM program refuses a value outside the hook's return range. Whether a
// hook honours the value after the run, and the -EPERM that cgroup skb
// reports for a program that returns 0 without setting one, are not
// modelled. Where BPF_PROG_TEST_RUN reports only the program's return
// value, set_retval is visible to the program itself and nowhere else. The
// semantics are checked by unit tests only: the kernel's test run supports
// no cgroup type that accepts the helpers.
func registerRetvalHelpers(h *HelperSet, _ *helperConfig) {
	h.Register(HelperGetRetval, func(c *Call) (uint64, error) {
		return uint64(int64(*retvalOf(c))), nil
	})
	h.Register(HelperSetRetval, func(c *Call) (uint64, error) {
		*retvalOf(c) = int32(c.R1)
		return 0, nil
	})
}

// retvalOf returns where the return value of the hook lives: the retval
// field of a getsockopt context, which the kernel makes the same value as the
// helpers' (Linux 5.18), else [ctx.Env.Retval].
func retvalOf(c *Call) *int32 {
	if s, ok := c.Context().(*ctx.Sockopt); ok && hasRetval(s) {
		return &s.Retval
	}
	return &c.Env().Retval
}

// hasRetval reports whether the context is a getsockopt one, the only layout
// with a retval field (at offset 36).
func hasRetval(s *ctx.Sockopt) bool {
	_, ok := s.Layout().FieldAt(36)
	return ok
}
