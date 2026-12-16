package cbpf

import (
	"errors"
	"fmt"
	"slices"

	"github.com/tehmaze/bpf"
)

// Errors reported by [Assembler.Assemble], wrapped in an [*AsmError]. Test
// with [errors.Is].
var (
	// ErrUndefinedLabel reports a jump to a label that was never bound, or
	// a label with an empty name passed to [Assembler.Label].
	ErrUndefinedLabel = errors.New("bpf: undefined label")

	// ErrDuplicateLabel reports a label bound twice.
	ErrDuplicateLabel = errors.New("bpf: duplicate label")

	// ErrJumpRange reports a jump that classic BPF cannot express: a
	// backward or self-referencing jump (classic jumps only go forward), or
	// a jump to a label bound after the last instruction. Jumps that are
	// merely too far for the 8-bit jt/jf fields are not errors, they are
	// relaxed through JA trampolines.
	ErrJumpRange = errors.New("bpf: jump out of range")

	// ErrUnusedLabel reports a label that no jump refers to. It is only
	// reported with [WithStrictLabels].
	ErrUnusedLabel = errors.New("bpf: unused label")
)

// AsmError is an error found by [Assembler.Assemble]. Assemble returns all
// of them joined with [errors.Join].
type AsmError struct {
	// Index is the position of the offending instruction among the emitted
	// ones (see [Assembler.Len]), or -1 when no instruction is involved.
	Index int

	// Label is the label concerned, if any.
	Label string

	// Err is the cause, one of the Err* sentinels of this package or the
	// error of the instruction's own assembly.
	Err error
}

func (e *AsmError) Error() string {
	switch {
	case e.Index >= 0 && e.Label != "":
		return fmt.Sprintf("bpf: asm: instruction %d, label %q: %v", e.Index, e.Label, e.Err)
	case e.Index >= 0:
		return fmt.Sprintf("bpf: asm: instruction %d: %v", e.Index, e.Err)
	case e.Label != "":
		return fmt.Sprintf("bpf: asm: label %q: %v", e.Label, e.Err)
	}
	return fmt.Sprintf("bpf: asm: %v", e.Err)
}

func (e *AsmError) Unwrap() error { return e.Err }

type asmConfig struct{ strict bool }

// AssembleOption configures [Assembler.Assemble].
type AssembleOption func(*asmConfig)

// WithStrictLabels makes Assemble report a label that no jump refers to as
// [ErrUnusedLabel], which usually points at a typo.
func WithStrictLabels() AssembleOption { return func(c *asmConfig) { c.strict = true } }

type asmKind uint8

const (
	asmPlain asmKind = iota // straight-line instruction
	asmCond                 // conditional jump to labels
	asmJA                   // unconditional jump to a label
)

type asmItem struct {
	kind asmKind
	ins  Instruction // asmPlain
	cond JumpTest    // asmCond
	val  uint32      // asmCond with a constant operand
	x    bool        // asmCond compares with X
	t, f string      // jump targets; t is the target of an asmJA
}

type asmLabel struct {
	name string
	idx  int // index of the item the label is bound to
}

// Assembler builds a classic BPF program from instructions and jumps to
// named labels. The zero value is ready to use; it is not safe for
// concurrent use.
//
// Emit adds straight-line instructions, [Assembler.Label] binds a name to the
// next instruction and the Jump methods emit jumps to names. The empty label
// "" in a jump means "the instruction that follows". Classic BPF jumps only
// go forward: a jump to a label bound earlier is an [ErrJumpRange] error.
//
// A conditional jump encodes its distance in 8 bits. When a target is more
// than 255 instructions away, Assemble reaches it through an unconditional
// JA (32-bit offset) placed right behind the jump, growing the program. The
// code of such a program therefore has more instructions than [Assembler.Len].
//
// Errors are recorded and reported by [Assembler.Assemble], so a program can
// be written without checking each call.
type Assembler struct {
	items  []asmItem
	labels []asmLabel
	bound  map[string]bool // names in labels
	dups   []AsmError
}

// Emit appends non-jump instructions, [RawInstruction] included. A jump
// instruction (Jump, JumpIf, JumpIfX or a raw jump) is rejected by Assemble
// with [bpf.ErrInvalidInstruction], since a fixed offset would not survive the
// relaxation; use the label methods instead.
func (a *Assembler) Emit(insns ...Instruction) {
	for _, in := range insns {
		a.items = append(a.items, asmItem{kind: asmPlain, ins: in})
	}
}

// Label binds name to the next instruction emitted (or, at the end of the
// program, to nothing, which makes jumps to it an [ErrJumpRange]). A name may
// be bound once; "" is not a valid name.
func (a *Assembler) Label(name string) {
	if name == "" {
		a.dups = append(a.dups, AsmError{Index: len(a.items), Err: fmt.Errorf("%w: empty label name", ErrUndefinedLabel)})
		return
	}
	if a.bound[name] {
		a.dups = append(a.dups, AsmError{Index: len(a.items), Label: name, Err: ErrDuplicateLabel})
		return
	}
	if a.bound == nil {
		a.bound = map[string]bool{}
	}
	a.bound[name] = true
	a.labels = append(a.labels, asmLabel{name: name, idx: len(a.items)})
}

// JumpIf emits "if A cond val goto trueLabel else goto falseLabel". Any
// [JumpTest] is accepted; those without an opcode of their own (JumpNotEqual,
// JumpLessThan, JumpLessOrEqual, JumpBitsNotSet) are encoded by swapping the
// two targets, as [Assemble] does with jt and jf.
func (a *Assembler) JumpIf(cond JumpTest, val uint32, trueLabel, falseLabel string) {
	a.items = append(a.items, asmItem{kind: asmCond, cond: cond, val: val, t: trueLabel, f: falseLabel})
}

// JumpIfX is like [Assembler.JumpIf] but compares A with X.
func (a *Assembler) JumpIfX(cond JumpTest, trueLabel, falseLabel string) {
	a.items = append(a.items, asmItem{kind: asmCond, cond: cond, x: true, t: trueLabel, f: falseLabel})
}

// Jump emits an unconditional jump (JA) to label.
func (a *Assembler) Jump(label string) {
	a.items = append(a.items, asmItem{kind: asmJA, t: label})
}

// Len returns the number of instructions emitted so far. Trampolines added
// by Assemble are not counted.
func (a *Assembler) Len() int { return len(a.items) }

// asmJumpOps maps a JumpTest to its opcode and whether the targets swap.
var asmJumpOps = map[JumpTest]struct {
	op   uint16
	flip bool
}{
	JumpEqual:          {jmpJEQ, false},
	JumpNotEqual:       {jmpJEQ, true},
	JumpGreaterThan:    {jmpJGT, false},
	JumpLessThan:       {jmpJGE, true},
	JumpGreaterOrEqual: {jmpJGE, false},
	JumpLessOrEqual:    {jmpJGT, true},
	JumpBitsSet:        {jmpJSET, false},
	JumpBitsNotSet:     {jmpJSET, true},
}

// resolved is the layout state of one item.
type resolved struct {
	op         uint16 // jumps: full opcode
	k          uint32
	raw        RawInstruction // plain instructions
	ti, fi     int            // target item index of each side, len(items) = end
	tFar, fFar bool           // side reached through a JA trampoline
}

func (r *resolved) size() int {
	n := 1
	if r.tFar {
		n++
	}
	if r.fFar {
		n++
	}
	return n
}

// Assemble resolves the labels and returns the program. It does not modify
// the Assembler, so it may be called again, and gives the same result. All
// errors found are returned together, as [*AsmError] values joined by
// [errors.Join]. The result is checked with [Validate]; a program too long
// or otherwise invalid is reported as an error wrapping [bpf.ErrInvalidProgram].
func (a *Assembler) Assemble(opts ...AssembleOption) ([]RawInstruction, error) {
	var cfg asmConfig
	for _, o := range opts {
		o(&cfg)
	}
	var errs []error
	fail := func(idx int, label string, err error) {
		errs = append(errs, &AsmError{Index: idx, Label: label, Err: err})
	}
	for i := range a.dups {
		errs = append(errs, &a.dups[i])
	}
	n := len(a.items)
	bound := make(map[string]int, len(a.labels))
	for _, l := range a.labels {
		bound[l.name] = l.idx
	}
	used := map[string]bool{}
	// target resolves a jump target of item i to an item index.
	target := func(i int, name string) (int, bool) {
		if name == "" {
			if i+1 >= n {
				fail(i, "", fmt.Errorf("%w: falls through past the last instruction", ErrJumpRange))
				return 0, false
			}
			return i + 1, true
		}
		used[name] = true
		idx, ok := bound[name]
		switch {
		case !ok:
			fail(i, name, ErrUndefinedLabel)
		case idx >= n:
			fail(i, name, fmt.Errorf("%w: bound after the last instruction", ErrJumpRange))
		case idx <= i:
			fail(i, name, fmt.Errorf("%w: backward jump to instruction %d", ErrJumpRange, idx))
		default:
			return idx, true
		}
		return 0, false
	}

	rs := make([]resolved, n)
	for i := range a.items {
		it := &a.items[i]
		r := &rs[i]
		switch it.kind {
		case asmPlain:
			if it.ins == nil {
				fail(i, "", fmt.Errorf("%w: nil instruction", bpf.ErrInvalidInstruction))
				continue
			}
			raw, err := it.ins.Assemble()
			switch {
			case err != nil:
				fail(i, "", err)
			case raw.Op&clsMask == clsJMP:
				fail(i, "", fmt.Errorf("%w: jump %#04x passed to Emit, use the label methods", bpf.ErrInvalidInstruction, raw.Op))
			default:
				r.raw = raw
			}
		case asmJA:
			r.op = clsJMP | jmpJA
			if ti, ok := target(i, it.t); ok {
				r.ti = ti
			}
		case asmCond:
			spec, ok := asmJumpOps[it.cond]
			if !ok {
				fail(i, "", fmt.Errorf("%w: unknown JumpTest %v", bpf.ErrInvalidInstruction, it.cond))
				continue
			}
			r.op = clsJMP | spec.op
			if it.x {
				r.op |= srcX
			} else {
				r.k = it.val
			}
			t, f := it.t, it.f
			if spec.flip {
				t, f = f, t
			}
			ti, tok := target(i, t)
			fi, fok := target(i, f)
			if tok && fok {
				r.ti, r.fi = ti, fi
			}
		}
	}
	for _, l := range a.labels {
		if cfg.strict && !used[l.name] {
			fail(l.idx, l.name, ErrUnusedLabel)
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}

	// Relaxation. pos[i] is the program position of item i. A side whose
	// target is more than 255 instructions away goes through a trampoline.
	// Trampolines only ever get added and each addition grows the program,
	// so at most 2n rounds happen and the fixed point is reached.
	pos := make([]int, n+1)
	layout := func() {
		p := 0
		for i := range rs {
			pos[i] = p
			p += rs[i].size()
		}
		pos[n] = p
	}
	for changed := true; changed; {
		changed = false
		layout()
		for i := range a.items {
			if a.items[i].kind != asmCond {
				continue
			}
			r := &rs[i]
			p := pos[i]
			if !r.tFar && pos[r.ti]-(p+1) > 255 {
				r.tFar, changed = true, true
			}
			if !r.fFar && pos[r.fi]-(p+1) > 255 {
				r.fFar, changed = true, true
			}
		}
	}
	layout()

	out := make([]RawInstruction, 0, pos[n])
	for i := range a.items {
		r := &rs[i]
		p := pos[i]
		switch a.items[i].kind {
		case asmPlain:
			out = append(out, r.raw)
		case asmJA:
			out = append(out, RawInstruction{Op: r.op, K: uint32(pos[r.ti] - (p + 1))})
		case asmCond:
			tp, fp := pos[r.ti], pos[r.fi]
			c := RawInstruction{Op: r.op, K: r.k}
			ja := func(from, to int) RawInstruction {
				return RawInstruction{Op: clsJMP | jmpJA, K: uint32(to - (from + 1))}
			}
			switch {
			case !r.tFar && !r.fFar:
				c.Jt, c.Jf = uint8(tp-(p+1)), uint8(fp-(p+1))
				out = append(out, c)
			case r.tFar && !r.fFar:
				c.Jf = uint8(fp - (p + 1))
				out = append(out, c, ja(p+1, tp))
			case !r.tFar && r.fFar:
				c.Jt = uint8(tp - (p + 1))
				out = append(out, c, ja(p+1, fp))
			default:
				c.Jf = 1
				out = append(out, c, ja(p+1, tp), ja(p+2, fp))
			}
		}
	}
	if err := Validate(out); err != nil {
		return nil, err
	}
	return slices.Clip(out), nil
}
