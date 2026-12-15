package seccomp

import (
	"strconv"

	"github.com/tehmaze/bpf/cbpf"
)

// Classic BPF opcodes used by the compiler.
const (
	opLdAbsW = 0x20 // LD W ABS
	opAndK   = 0x54 // ALU AND K
	opJA     = 0x05 // JMP JA
	opJEQ    = 0x15 // JMP JEQ K
	opJGT    = 0x25 // JMP JGT K
	opJGE    = 0x35 // JMP JGE K
	opRetK   = 0x06 // RET K
)

// label names a position in the program under assembly.
type label int

// fall is the jump target "the instruction after this one".
const fall label = -1

// assembler is a thin adapter over [cbpf.Assembler] that gives the compiler
// integer labels and its compact emit helpers. Relaxation of long jumps
// (JA trampolines) is done by the public assembler.
type assembler struct {
	a cbpf.Assembler
	n int // labels created
}

func (a *assembler) newLabel() label {
	a.n++
	return label(a.n - 1)
}

// name is the assembler label for l; fall is the empty label.
func name(l label) string {
	if l == fall {
		return ""
	}
	return "L" + strconv.Itoa(int(l))
}

// bind attaches l to the next instruction emitted.
func (a *assembler) bind(l label) { a.a.Label(name(l)) }

func (a *assembler) ldAbs(off uint32) {
	a.a.Emit(cbpf.RawInstruction{Op: opLdAbsW, K: off})
}

func (a *assembler) and(k uint32) { a.a.Emit(cbpf.RawInstruction{Op: opAndK, K: k}) }

func (a *assembler) ret(v uint32) { a.a.Emit(cbpf.RawInstruction{Op: opRetK, K: v}) }

func (a *assembler) ja(t label) { a.a.Jump(name(t)) }

// jmp emits a conditional jump (op is opJEQ, opJGT or opJGE) comparing the
// accumulator with k.
func (a *assembler) jmp(op uint16, k uint32, t, f label) {
	var cond cbpf.JumpTest
	switch op {
	case opJEQ:
		cond = cbpf.JumpEqual
	case opJGT:
		cond = cbpf.JumpGreaterThan
	default:
		cond = cbpf.JumpGreaterOrEqual
	}
	a.a.JumpIf(cond, k, name(t), name(f))
}

// assemble lays out the program and returns its raw instructions.
func (a *assembler) assemble() ([]cbpf.RawInstruction, error) { return a.a.Assemble() }
