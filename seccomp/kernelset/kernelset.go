package kernelset

import (
	"github.com/tehmaze/bpf/kernel"
	"github.com/tehmaze/bpf/seccomp"
)

// Features returns the features of s for seccomp.CompileOptions.Features,
// named after s. A nil set, the latest kernel, gives nil: no feature set, and
// so no restriction.
//
// A set that was measured on one architecture has no system call data for the
// compat ABIs of that machine. They are read by the native architecture: i386
// and x32 follow x86_64, and arm follows aarch64. This is close for the
// backports of a distribution, which wire the compat entries along with the
// native ones. A call that the compat ABI has had since
// seccomp.SyscallBaseline is not read as absent, because the native ABI can
// lack a call, such as set_thread_area on x86_64, that the compat ABI always
// had; it is unknown instead. An architecture of another family is unknown.
func Features(s *kernel.Set) seccomp.Features {
	if s == nil {
		return nil
	}

	f := features{set: s, readAs: map[seccomp.Arch]seccomp.Arch{}}

	native, err := seccomp.ParseArch(s.Arch())
	if err != nil {
		return f // a set that is not tied to an architecture
	}

	for _, a := range compat[native] {
		if !hasSyscalls(s, a) {
			f.readAs[a] = native
		}
	}

	return f
}

// compat are the architectures whose calls a machine also runs.
var compat = map[seccomp.Arch][]seccomp.Arch{
	seccomp.ArchX86_64:  {seccomp.ArchI386, seccomp.ArchX32},
	seccomp.ArchAARCH64: {seccomp.ArchARM},
}

// hasSyscalls reports whether s has any system call data for a.
func hasSyscalls(s *kernel.Set, a seccomp.Arch) bool {
	for range s.Syscalls(a.String()) {
		return true
	}

	return false
}

// features is a set seen as seccomp.Features.
type features struct {
	set *kernel.Set

	// readAs maps a compat architecture without data to the native one.
	readAs map[seccomp.Arch]seccomp.Arch
}

func (f features) Name() string { return f.set.Name() }

func (f features) Action(a seccomp.Action) seccomp.FeatureState {
	// Both types hold the SECCOMP_RET_* value of the class.
	return state(f.set.SeccompAction(kernel.SeccompAction(a.Kind())))
}

func (f features) Syscall(arch seccomp.Arch, name string) seccomp.FeatureState {
	native, compatArch := f.readAs[arch]
	if !compatArch {
		return state(f.set.Syscall(arch.String(), name))
	}

	s := state(f.set.Syscall(native.String(), name))
	if since, ok := arch.SyscallSince(name); s == seccomp.FeatureAbsent && ok && since == seccomp.SyscallBaseline {
		return seccomp.FeatureUnknown
	}

	return s
}

func state(s kernel.State) seccomp.FeatureState {
	switch s {
	case kernel.Present:
		return seccomp.FeaturePresent
	case kernel.Absent:
		return seccomp.FeatureAbsent
	}

	return seccomp.FeatureUnknown
}
