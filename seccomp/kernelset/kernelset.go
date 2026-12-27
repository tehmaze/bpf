package kernelset

import (
	"github.com/tehmaze/bpf/kernel"
	"github.com/tehmaze/bpf/seccomp"
)

// Features returns the features of s for seccomp.CompileOptions.Features,
// named after s. A nil set, the latest kernel, gives nil: no feature set, and
// so no restriction.
func Features(s *kernel.Set) seccomp.Features {
	if s == nil {
		return nil
	}

	return features{s}
}

// features is a set seen as seccomp.Features.
type features struct {
	set *kernel.Set
}

func (f features) Name() string { return f.set.Name() }

func (f features) Action(a seccomp.Action) seccomp.FeatureState {
	// Both types hold the SECCOMP_RET_* value of the class.
	return state(f.set.SeccompAction(kernel.SeccompAction(a.Kind())))
}

func (f features) Syscall(arch seccomp.Arch, name string) seccomp.FeatureState {
	return state(f.set.Syscall(arch.String(), name))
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
