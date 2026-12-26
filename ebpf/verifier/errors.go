package verifier

import (
	"errors"
	"fmt"
)

// Kind classifies a rejection. A kind is coarser than the message: the
// agreement matrix compares kinds, since the kernel's wording changes
// between releases.
type Kind uint8

// Kinds of rejection.
const (
	// KindOther is a rejection that fits no other kind.
	KindOther Kind = iota

	// KindStructure is a malformed program: a bad opcode, a jump out of
	// range, unreachable code, a missing exit.
	KindStructure

	// KindUninit is a read of an uninitialised register or stack slot.
	KindUninit

	// KindMemAccess is a load or store outside the bounds of the memory a
	// pointer may reach, or through a value that is no pointer.
	KindMemAccess

	// KindPointerArith is arithmetic that the verifier does not allow on a
	// pointer, or a pointer leak.
	KindPointerArith

	// KindHelper is a bad helper call: an unknown or unavailable helper, or
	// an argument of the wrong type.
	KindHelper

	// KindContext is a bad access to the program context.
	KindContext

	// KindReturn is a bad return value for the program type.
	KindReturn

	// KindLoop is an infinite loop or a back-edge the kernel refuses.
	KindLoop

	// KindComplexity is a program that exceeds the complexity limit.
	KindComplexity

	// KindLimit is a program over another limit: stack size, call depth,
	// subprograms, tail calls.
	KindLimit

	// KindUnsupported is a feature the kernel does not have.
	KindUnsupported
)

var kindNames = [...]string{
	KindOther:        "other",
	KindStructure:    "structure",
	KindUninit:       "uninit",
	KindMemAccess:    "mem-access",
	KindPointerArith: "pointer-arith",
	KindHelper:       "helper",
	KindContext:      "context",
	KindReturn:       "return",
	KindLoop:         "loop",
	KindComplexity:   "complexity",
	KindLimit:        "limit",
	KindUnsupported:  "unsupported",
}

// String returns the kind's short name, as used in the agreement matrix.
func (k Kind) String() string {
	if int(k) < len(kindNames) {
		return kindNames[k]
	}
	return fmt.Sprintf("kind(%d)", uint8(k))
}

// ErrNotImplemented is returned for a program that uses something the
// verifier cannot judge yet. It is neither an acceptance nor a rejection. The
// message ends with the slot of the instruction where the walk stopped, when
// there is one.
var ErrNotImplemented = errors.New("verifier: not implemented")

// Errors for an input that a program needs and the caller did not give. The
// error of [Verify] wraps one of them together with [ErrNotImplemented].
var (
	// ErrNeedKernelBTF is for a program that needs [WithKernelBTF].
	ErrNeedKernelBTF = errors.New("verifier: the kernel's BTF is missing")

	// ErrNeedAttachTarget is for a program that needs [Program.AttachTo].
	ErrNeedAttachTarget = errors.New("verifier: the attach target is missing")
)

// needError is an [ErrNotImplemented] that the caller can cure with an input.
type needError struct {
	msg string

	// input is one of the ErrNeed errors.
	input error
}

func (e *needError) Error() string { return ErrNotImplemented.Error() + ": " + e.msg }

func (e *needError) Unwrap() []error { return []error{ErrNotImplemented, e.input} }

// need builds the error for a missing input.
func need(input error, format string, args ...any) error {
	return &needError{msg: fmt.Sprintf(format, args...), input: input}
}

// Error is a rejection. Msg is worded as the kernel words it in its log,
// for example "R1 invalid mem access 'scalar'".
type Error struct {
	// Insn is the raw slot index of the offending instruction, or -1 for a
	// rejection of the whole program.
	Insn int

	// Msg is the kernel's message.
	Msg string

	// Kind classifies the message.
	Kind Kind

	// Line is the source line of Insn when the program has line info.
	Line *LineInfo
}

func (e *Error) Error() string {
	s := e.Msg
	if e.Insn >= 0 {
		s = fmt.Sprintf("insn %d: %s", e.Insn, e.Msg)
	}
	if e.Line != nil {
		s += fmt.Sprintf(" (%s:%d)", e.Line.File, e.Line.Line)
	}
	return s
}
