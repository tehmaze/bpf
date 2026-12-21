package ebpf

import (
	"errors"

	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/support/kernel"
)

// ErrNotVerified is wrapped by the error of a [Verifier] that cannot judge a
// program, such as one of a program type whose rules it does not have. [New]
// does not fail on it: the VM is created as without the verifier, and
// [VM.Unverified] returns the error.
var ErrNotVerified = errors.New("ebpf: program not verified")

// VerifyInput is what [New] tells a [Verifier] about a program besides its
// instructions, taken from the options New was given.
type VerifyInput struct {
	// ProgramType is the type set with [WithProgramType], or
	// [progs.TypeUnspec] when none was set.
	ProgramType progs.Type

	// Features is the set of [WithKernel] or [WithFeatures]; nil means the
	// newest kernel.
	Features *kernel.Set

	// Maps are the maps of [WithMaps]; LD_IMM64 map loads name them by index.
	Maps []maps.Map

	// Externs are the externs of [WithExterns]; kfunc calls and ksym loads
	// name them by index.
	Externs []Extern
}

// Verifier judges a program the way the kernel's verifier does, tracking
// what each register and stack slot holds on every path. Package
// [github.com/tehmaze/bpf/ebpf/verifier] provides one.
//
// Verify returns nil to accept the program, an error wrapping
// [ErrNotVerified] when it cannot judge it, and any other error to reject it.
type Verifier interface {
	Verify(insns []Instruction, in VerifyInput) error
}

// WithVerifier makes [New] run v after the structural checks of [Validate]
// pass. New fails with the error of v when v rejects the program. When v
// cannot judge it, New creates the VM anyway and [VM.Unverified] says why.
// [Validate] itself does not run v.
func WithVerifier(v Verifier) Option {
	return func(c *config) { c.verifier = v }
}

// Unverified returns the error, wrapping [ErrNotVerified], with which the
// verifier of [WithVerifier] declined to judge the program. It returns nil
// when that verifier accepted the program or when none was set.
func (vm *VM) Unverified() error { return vm.unverified }

// track runs the verifier of [WithVerifier], if any. It returns the error
// that fails New, and the error that leaves the program unverified.
func (c *config) track(insns []Instruction) (reject, unverified error) {
	if c.verifier == nil {
		return nil, nil
	}
	in := VerifyInput{Features: c.features, Maps: c.maps, Externs: c.externs}
	if c.hasProgType {
		in.ProgramType = c.progType
	}
	err := c.verifier.Verify(insns, in)
	if errors.Is(err, ErrNotVerified) {
		return nil, err
	}
	return err, nil
}
