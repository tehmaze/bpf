package ebpf

import (
	"bytes"
)

// KfuncFlags are the properties of a kfunc that the verifier acts on: the
// KF_* flags of the kernel, as far as this package models them.
type KfuncFlags uint16

// Kfunc flags.
const (
	// KfuncAcquire marks a kfunc that returns a reference the program must
	// release (KF_ACQUIRE).
	KfuncAcquire KfuncFlags = 1 << iota

	// KfuncRelease marks a kfunc that releases the reference in its first
	// pointer argument (KF_RELEASE).
	KfuncRelease

	// KfuncRetNull marks a kfunc whose pointer result may be NULL
	// (KF_RET_NULL).
	KfuncRetNull

	// KfuncTrustedArgs requires its pointer arguments to be trusted
	// (KF_TRUSTED_ARGS).
	KfuncTrustedArgs

	// KfuncSleepable marks a kfunc that can sleep and so only sleepable
	// programs may call (KF_SLEEPABLE).
	KfuncSleepable

	// KfuncDestructive marks a kfunc with side effects on the system
	// (KF_DESTRUCTIVE).
	KfuncDestructive

	// KfuncRCUProtected requires its pointer arguments to be RCU protected
	// (KF_RCU).
	KfuncRCUProtected
)

// KfuncProto is the prototype of a kfunc: what its arguments must be and what
// it returns, in the terms of [HelperProto].
type KfuncProto struct {
	// Name is the kfunc's name, such as "bpf_strnstr".
	Name string

	// Args are the kinds of r1 to r5, Ret the kind of r0.
	Args [5]ArgKind
	Ret  RetKind

	// Flags are the kfunc's KF_* flags.
	Flags KfuncFlags
}

// KfuncPrototype returns the prototype of the default kfunc called name, and
// false for a kfunc this package has no prototype for.
func KfuncPrototype(name string) (KfuncProto, bool) {
	p, ok := kfuncProtos[name]
	return p, ok
}

var kfuncProtos = map[string]KfuncProto{}

func addKfuncProtos(ps ...KfuncProto) {
	for _, p := range ps {
		kfuncProtos[p.Name] = p
	}
}

// kfuncRegistrars add the kfuncs of the kfunc_*.go files to a new default set.
var kfuncRegistrars []func(*KfuncSet)

// DefaultKfuncs returns a new set with the kfuncs that make sense in user
// space, the ones that the BPF objects of Tetragon v1.8 reference:
//
//	bpf_strnstr, bpf_strncasestr      string search (kfunc_str.go)
//	bpf_iter_num_new, _next, _destroy open-coded numeric iterator
//	bpf_iter_task_vma_new, _next, _destroy  task VMA iterator (no VMAs)
//	bpf_copy_from_user_str            copy a user string, from Env.User
//	bpf_sock_destroy                  abort a socket of Env.Sockets (kfunc_sock.go)
//	bpf_dynptr_*, bpf_probe_read_*_dynptr  dynptr kfuncs (kfunc_dynptr.go)
//	bpf_cpumask_create, _acquire, _release, _set_cpu, _test_cpu  (kfunc_cpumask.go)
//
// The bpf_cgroup_from_id, bpf_cgroup_acquire and bpf_cgroup_release kfuncs are
// left out: the VM has no set of cgroups to look an id up in, so any answer
// would be made up. A program that calls one fails with [ErrUnknownKfunc]; a
// host that has cgroups can register the kfunc on a [KfuncSet].
//
// See the documentation of each function in kfunc_str.go and kfunc_iter.go
// for its result values; [KfuncPrototype] describes their arguments.
func DefaultKfuncs() *KfuncSet {
	s := NewKfuncSet()
	for _, r := range kfuncRegistrars {
		r(s)
	}
	return s
}

func lowerASCII(b []byte) []byte {
	if !bytes.ContainsFunc(b, func(r rune) bool { return 'A' <= r && r <= 'Z' }) {
		return b
	}
	out := make([]byte, len(b))
	for i, ch := range b {
		if 'A' <= ch && ch <= 'Z' {
			ch += 'a' - 'A'
		}
		out[i] = ch
	}
	return out
}
