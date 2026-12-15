package seccomp

import (
	"fmt"

	"github.com/tehmaze/bpf"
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

type asmKind uint8

const (
	kindPlain asmKind = iota // straight-line instruction or RET
	kindCond                 // conditional jump to labels
	kindJA                   // unconditional jump to a label
)

type asmInsn struct {
	op   uint16
	k    uint32
	kind asmKind
	t, f label // targets of a kindCond; t is the target of a kindJA

	// Relaxation state of a kindCond: a side whose target is more than 255
	// instructions away is reached through a JA trampoline placed directly
	// behind the jump.
	tFar, fFar bool
}

// size is the number of instructions insn expands to.
func (i *asmInsn) size() int {
	if i.kind != kindCond {
		return 1
	}
	n := 1
	if i.tFar {
		n++
	}
	if i.fFar {
		n++
	}
	return n
}

// assembler builds a classic BPF program from instructions that jump to
// labels. Conditional jumps carry 8-bit offsets; where a target is out of
// reach, [assembler.assemble] inserts JA trampolines (whose offset is 32
// bits) until every jump fits.
type assembler struct {
	ins    []asmInsn
	labels []int // instruction index each label is bound to, -1 if unbound
}

func (a *assembler) newLabel() label {
	a.labels = append(a.labels, -1)
	return label(len(a.labels) - 1)
}

// bind attaches l to the next instruction emitted.
func (a *assembler) bind(l label) { a.labels[l] = len(a.ins) }

func (a *assembler) ldAbs(off uint32) {
	a.ins = append(a.ins, asmInsn{op: opLdAbsW, k: off})
}

func (a *assembler) and(k uint32) { a.ins = append(a.ins, asmInsn{op: opAndK, k: k}) }

func (a *assembler) ret(v uint32) { a.ins = append(a.ins, asmInsn{op: opRetK, k: v}) }

func (a *assembler) ja(t label) {
	a.ins = append(a.ins, asmInsn{op: opJA, kind: kindJA, t: t})
}

// jmp emits a conditional jump (op is opJEQ, opJGT or opJGE) comparing the
// accumulator with k.
func (a *assembler) jmp(op uint16, k uint32, t, f label) {
	a.ins = append(a.ins, asmInsn{op: op, k: k, kind: kindCond, t: t, f: f})
}

// target is the absolute position of target l for the instruction at index i.
func (a *assembler) target(pos []int, i int, l label) (int, error) {
	if l == fall {
		return pos[i+1], nil
	}
	idx := a.labels[l]
	if idx < 0 {
		return 0, fmt.Errorf("seccomp: internal error: unbound label %d", l)
	}
	return pos[idx], nil
}

// assemble lays out the program and returns its raw instructions.
func (a *assembler) assemble() ([]bpf.RawInstruction, error) {
	pos := make([]int, len(a.ins)+1)
	layout := func() {
		p := 0
		for i := range a.ins {
			pos[i] = p
			p += a.ins[i].size()
		}
		pos[len(a.ins)] = p
	}
	// Relaxation: far flags only ever turn on, so this terminates.
	for changed := true; changed; {
		changed = false
		layout()
		for i := range a.ins {
			in := &a.ins[i]
			if in.kind != kindCond {
				continue
			}
			p := pos[i]
			tp, err := a.target(pos, i, in.t)
			if err != nil {
				return nil, err
			}
			fp, err := a.target(pos, i, in.f)
			if err != nil {
				return nil, err
			}
			if !in.tFar && tp-(p+1) > 255 {
				in.tFar, changed = true, true
			}
			if !in.fFar && fp-(p+1) > 255 {
				in.fFar, changed = true, true
			}
		}
	}
	layout()

	out := make([]bpf.RawInstruction, 0, pos[len(a.ins)])
	for i := range a.ins {
		in := &a.ins[i]
		p := pos[i]
		switch in.kind {
		case kindPlain:
			out = append(out, bpf.RawInstruction{Op: in.op, K: in.k})
		case kindJA:
			tp, err := a.target(pos, i, in.t)
			if err != nil {
				return nil, err
			}
			if tp < p+1 {
				return nil, fmt.Errorf("seccomp: internal error: backward jump")
			}
			out = append(out, bpf.RawInstruction{Op: opJA, K: uint32(tp - (p + 1))})
		case kindCond:
			tp, err := a.target(pos, i, in.t)
			if err != nil {
				return nil, err
			}
			fp, err := a.target(pos, i, in.f)
			if err != nil {
				return nil, err
			}
			if tp < p+1 || fp < p+1 {
				return nil, fmt.Errorf("seccomp: internal error: backward jump")
			}
			c := bpf.RawInstruction{Op: in.op, K: in.k}
			switch {
			case !in.tFar && !in.fFar:
				c.Jt, c.Jf = uint8(tp-(p+1)), uint8(fp-(p+1))
				out = append(out, c)
			case in.tFar && !in.fFar:
				c.Jt, c.Jf = 0, uint8(fp-(p+1))
				out = append(out, c, bpf.RawInstruction{Op: opJA, K: uint32(tp - (p + 2))})
			case !in.tFar && in.fFar:
				c.Jt, c.Jf = uint8(tp-(p+1)), 0
				out = append(out, c, bpf.RawInstruction{Op: opJA, K: uint32(fp - (p + 2))})
			default:
				c.Jt, c.Jf = 0, 1
				out = append(out, c,
					bpf.RawInstruction{Op: opJA, K: uint32(tp - (p + 2))},
					bpf.RawInstruction{Op: opJA, K: uint32(fp - (p + 3))})
			}
		}
	}
	return out, nil
}
