package ebpf

import (
	"errors"

	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/kernel"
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

	// Load is the load information of [WithLoadInfo], or nil when New was
	// given none: then nothing is known about the attach type, flags and
	// functions, which is not the same as attach type 0.
	Load *LoadInfo
}

// VerifyOutput is what a [Verifier] learned about a program it accepted.
type VerifyOutput struct {
	// CtxSize is, for a syscall program, the smallest context buffer it may
	// run with: the end of the furthest context access on any path. It is
	// zero for the other program types.
	CtxSize int
}

// Verifier judges a program the way the kernel's verifier does, tracking
// what each register and stack slot holds on every path. Package
// [github.com/tehmaze/bpf/ebpf/verifier] provides one.
//
// Verify returns nil to accept the program, an error wrapping
// [ErrNotVerified] when it cannot judge it, and any other error to reject it.
// The output counts only with a nil error.
type Verifier interface {
	Verify(insns []Instruction, in VerifyInput) (VerifyOutput, error)
}

// WithVerifier makes [New] run v after the structural checks of [Validate]
// pass. New fails with the error of v when v rejects the program. When v
// cannot judge it, New creates the VM anyway and [VM.Unverified] says why.
// [VM.Run] and [VM.RunRaw] refuse a context buffer that is shorter than the
// [VerifyOutput.CtxSize] of an accepted program.
//
// v judges the instructions that New is given. Without [WithLoadInfo] it
// sees every subprogram as a static function, checked at each call with the
// arguments of that call, and no load flags. The kernel checks a global
// function on its own, for any argument its type allows, and may refuse an
// object that has one although v accepts its instructions. With the BTF and
// func_info of WithLoadInfo, v can check global functions as the kernel
// does.
//
// [Validate] itself does not run v.
func WithVerifier(v Verifier) Option {
	return func(c *config) { c.verifier = v }
}

// Unverified returns the error, wrapping [ErrNotVerified], with which the
// verifier of [WithVerifier] declined to judge the program. It returns nil
// when that verifier accepted the program or when none was set.
func (vm *VM) Unverified() error { return vm.unverified }

// track runs the verifier of [WithVerifier], if any. It returns what the
// verifier learned about an accepted program, the error that fails New, and
// the error that leaves the program unverified.
func (c *config) track(insns []Instruction) (out VerifyOutput, reject, unverified error) {
	if c.verifier == nil {
		return VerifyOutput{}, nil, nil
	}
	in := VerifyInput{Features: c.features, Maps: c.maps, Externs: c.externs, Load: c.load}
	if c.hasProgType {
		in.ProgramType = c.progType
	}
	out, err := c.verifier.Verify(insns, in)
	switch {
	case errors.Is(err, ErrNotVerified):
		return VerifyOutput{}, nil, err
	case err != nil:
		return VerifyOutput{}, err, nil
	}
	return out, nil, nil
}
