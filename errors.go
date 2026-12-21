package bpf

import (
	"errors"
	"fmt"
)

// Sentinel errors shared by the classic and extended BPF implementations.
// Errors returned by this module wrap one of these; test with [errors.Is].
var (
	// ErrInvalidInstruction reports an instruction that cannot be decoded
	// or whose encoding is not permitted.
	ErrInvalidInstruction = errors.New("bpf: invalid instruction")

	// ErrInvalidProgram reports a program that fails validation as a whole
	// (empty, too long, bad jump target, missing terminator, ...).
	ErrInvalidProgram = errors.New("bpf: invalid program")

	// ErrOutOfBounds reports a memory access outside a valid region.
	ErrOutOfBounds = errors.New("bpf: out of bounds access")

	// ErrInstructionLimit reports that a run exceeded its instruction budget.
	ErrInstructionLimit = errors.New("bpf: instruction limit exceeded")

	// ErrCallDepth reports that the call stack exceeded its maximum depth.
	ErrCallDepth = errors.New("bpf: call depth exceeded")

	// ErrUnknownHelper reports a call to a helper that is not registered.
	ErrUnknownHelper = errors.New("bpf: unknown helper")

	// ErrShortBuffer reports bytecode whose length is not a whole number
	// of instructions, or a context that is too short for the program.
	ErrShortBuffer = errors.New("bpf: short buffer")
)

// InstructionError annotates an error with the program counter of the
// instruction that caused it.
type InstructionError struct {
	PC  int
	Err error
}

func (e *InstructionError) Error() string {
	return fmt.Sprintf("pc %d: %v", e.PC, e.Err)
}

func (e *InstructionError) Unwrap() error { return e.Err }
