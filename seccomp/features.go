package seccomp

// FeatureState is the answer of [Features]: present, absent or unknown.
type FeatureState uint8

// The answers of [Features].
const (
	// FeatureUnknown means nobody knows whether the kernel has it. It counts
	// as present unless [CompileOptions.StrictFeatures] is set.
	FeatureUnknown FeatureState = iota

	// FeaturePresent means the kernel has it.
	FeaturePresent

	// FeatureAbsent means the kernel does not have it.
	FeatureAbsent
)

// Features describes the kernel a filter is for by what it has, not by its
// release, for [CompileOptions.Features]. It is the answer for kernels whose
// release says little about them, such as distribution kernels with
// backports. Package seccomp/kernelset makes one from a kernel profile.
type Features interface {
	// Name names the kernel in messages, such as "rhel-9.4".
	Name() string

	// Action reports whether the kernel has the action class of a (data bits
	// ignored).
	Action(a Action) FeatureState

	// Syscall reports whether the kernel has the system call name on arch.
	Syscall(arch Arch, name string) FeatureState
}

// available reports whether s counts as present under o.
func (o CompileOptions) available(s FeatureState) bool {
	return s == FeaturePresent || (s == FeatureUnknown && !o.StrictFeatures)
}
