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

// asmItem is one instruction recorded by the assembler. For a JA, t is the
// target; for a conditional jump, t and f are the targets.
type asmItem struct {
	op   uint16
	k    uint32
	t, f label
}

// assembler records the compiler's instructions with integer labels. It
// lays them out with [cbpf.Assembler], which relaxes long jumps through JA
// trampolines, either as recorded (assemble) or after the optimizer has
// rewritten them (optimize).
type assembler struct {
	items []asmItem
	binds map[label]int // label -> index of the item it is bound to
	n     int           // labels created
}

func (a *assembler) newLabel() label {
	a.n++
	return label(a.n - 1)
}

// name is the cbpf assembler label for l; fall is the empty label.
func name(l label) string {
	if l == fall {
		return ""
	}
	return "L" + strconv.Itoa(int(l))
}

// bind attaches l to the next instruction emitted.
func (a *assembler) bind(l label) {
	if a.binds == nil {
		a.binds = map[label]int{}
	}
	a.binds[l] = len(a.items)
}

func (a *assembler) emit(it asmItem) { a.items = append(a.items, it) }

func (a *assembler) ldAbs(off uint32) { a.emit(asmItem{op: opLdAbsW, k: off}) }

func (a *assembler) and(k uint32) { a.emit(asmItem{op: opAndK, k: k}) }

func (a *assembler) ret(v uint32) { a.emit(asmItem{op: opRetK, k: v}) }

func (a *assembler) ja(t label) { a.emit(asmItem{op: opJA, t: t}) }

// jmp emits a conditional jump (op is opJEQ, opJGT or opJGE) comparing the
// accumulator with k.
func (a *assembler) jmp(op uint16, k uint32, t, f label) {
	a.emit(asmItem{op: op, k: k, t: t, f: f})
}

// jumpTest maps a conditional jump opcode to its cbpf test.
func jumpTest(op uint16) cbpf.JumpTest {
	switch op {
	case opJEQ:
		return cbpf.JumpEqual
	case opJGT:
		return cbpf.JumpGreaterThan
	}
	return cbpf.JumpGreaterOrEqual
}

// assemble lays out the program as recorded and returns its raw
// instructions.
func (a *assembler) assemble() ([]cbpf.RawInstruction, error) {
	at := make(map[int][]label, len(a.binds))
	for l, i := range a.binds {
		at[i] = append(at[i], l)
	}
	var ca cbpf.Assembler
	for i, it := range a.items {
		for _, l := range at[i] {
			ca.Label(name(l))
		}
		switch it.op {
		case opJA:
			ca.Jump(name(it.t))
		case opJEQ, opJGT, opJGE:
			ca.JumpIf(jumpTest(it.op), it.k, name(it.t), name(it.f))
		default:
			ca.Emit(cbpf.RawInstruction{Op: it.op, K: it.k})
		}
	}
	for l, i := range a.binds {
		if i == len(a.items) {
			ca.Label(name(l)) // bound past the end: an error for any jump to it
		}
	}
	return ca.Assemble()
}
