package ebpf

import (
	"errors"
	"fmt"
	"math"
	"sort"
)

// Errors reported by [Assembler.Assemble]. Each is wrapped by an [*AsmError].
var (
	// ErrUndefinedLabel means a jump or call names a label that was never
	// defined, or one that sits after the last instruction and so marks no
	// instruction.
	ErrUndefinedLabel = errors.New("ebpf: undefined label")

	// ErrDuplicateLabel means a label name was defined more than once.
	ErrDuplicateLabel = errors.New("ebpf: duplicate label")

	// ErrJumpRange means a jump or call offset does not fit its field and
	// could not be promoted to a long jump.
	ErrJumpRange = errors.New("ebpf: jump out of range")

	// ErrUnusedLabel means a label was defined but never targeted. It is
	// only reported with [WithStrictLabels].
	ErrUnusedLabel = errors.New("ebpf: unused label")

	// ErrNotJump means [Assembler.Jump] was given an instruction that is not
	// a conditional jump, JA, gotol or may_goto.
	ErrNotJump = errors.New("ebpf: not a jump instruction")
)

// AsmError describes one problem found by [Assembler.Assemble].
type AsmError struct {
	// Index is the position in emit order (counting instructions, not
	// slots) of the offending jump or call; for [ErrDuplicateLabel] and
	// [ErrUnusedLabel] it is the position of the instruction the label binds
	// to.
	Index int

	// Label is the label involved, if any.
	Label string

	// Err is the cause, wrapping one of the Err* sentinels.
	Err error
}

// Error implements error.
func (e *AsmError) Error() string {
	if e.Label != "" {
		return fmt.Sprintf("ebpf: assemble: instruction %d: label %q: %v", e.Index, e.Label, e.Err)
	}
	return fmt.Sprintf("ebpf: assemble: instruction %d: %v", e.Index, e.Err)
}

// Unwrap returns the sentinel error.
func (e *AsmError) Unwrap() error { return e.Err }

// AssembleOption configures [Assembler.Assemble].
type AssembleOption func(*asmConfig)

type asmConfig struct {
	longJumps bool
	strict    bool
}

// WithLongJumps lets Assemble promote jumps whose offset does not fit the
// 16-bit field. See [Assembler] for the rewrites. Promotion emits gotol,
// which needs cpu v4 (Linux 6.6, or the matching [WithKernel] version).
// Without this option an out-of-range jump is an [ErrJumpRange] error.
func WithLongJumps() AssembleOption { return func(c *asmConfig) { c.longJumps = true } }

// WithStrictLabels makes a label that no Jump or Call targets an
// [ErrUnusedLabel] error.
func WithStrictLabels() AssembleOption { return func(c *asmConfig) { c.strict = true } }

type asmKind uint8

const (
	asmPlain asmKind = iota
	asmJump
	asmCall
	asmFunc
)

type asmItem struct {
	insn  Instruction
	kind  asmKind
	label string
}

type asmLabel struct {
	name  string
	index int
}

// Assembler builds an eBPF program from instructions and symbolic labels,
// computing jump and call offsets. The zero value is ready to use. It is not
// safe for concurrent use; Assemble does not modify it, so it may be called
// repeatedly.
//
// Labels are not instructions: [Assembler.Label] binds a name to the next
// instruction emitted, and [Assembler.Jump], [Assembler.Call] and
// [Assembler.LdFunc] name a label whose offset Assemble fills in. Offsets are computed in raw 8-byte
// slots, so an LD_IMM64 counts as two. By construction a jump lands on the
// first slot of an instruction, never inside an LD_IMM64.
//
// A label may be the target of any number of jumps, before or after its
// definition. A label after the last instruction marks nothing: it is an
// error to jump to it, so end a program with an instruction such as exit.
//
// # Long jumps
//
// With [WithLongJumps], a jump whose offset does not fit in 16 bits is
// rewritten:
//
//   - JA becomes gotol, which has a 32-bit offset;
//   - a conditional jump "if c goto T" becomes "if !c goto +1; gotol T",
//     with !c the exact inverse (jeq/jne, jgt/jle, jge/jlt, jsgt/jsle,
//     jsge/jslt, in 64 and 32-bit forms, immediate or register);
//   - JSET has no inverse, so "if a&b goto T" becomes
//     "if a&b goto +1; ja +1; gotol T": the jset reaches the gotol, and the
//     fall-through jumps over it.
//
// Promotion makes the program longer, which can push other jumps out of
// range, so Assemble repeats until nothing changes. A jump is only ever
// promoted, never demoted, and promoting only grows distances, so each round
// promotes at least one of the finitely many jumps and the process stops
// after at most as many rounds as there are jumps. Offsets already written
// into instructions given to [Assembler.Emit] are not adjusted.
//
// gotol needs cpu v4 (Linux 6.6). Gotol and Call offsets are 32-bit and
// never promoted.
type Assembler struct {
	items  []asmItem
	labels []asmLabel
}

// Emit appends instructions. Offsets in them are used as given.
func (a *Assembler) Emit(insns ...Instruction) {
	for _, in := range insns {
		a.items = append(a.items, asmItem{insn: in})
	}
}

// Label binds name to the next instruction emitted.
func (a *Assembler) Label(name string) {
	a.labels = append(a.labels, asmLabel{name: name, index: len(a.items)})
}

// Jump appends insn, a conditional jump, JA, Gotol or MayGoto, whose offset
// (Off, or Imm for Gotol) is filled in by Assemble to reach label. Any other
// instruction is an [ErrNotJump] error at Assemble. A may_goto has no long
// form: its 16-bit offset is never promoted.
func (a *Assembler) Jump(insn Instruction, label string) {
	a.items = append(a.items, asmItem{insn: insn, kind: asmJump, label: label})
}

// Call appends a bpf-to-bpf call ([CallRel]) of the function that starts at
// label.
func (a *Assembler) Call(label string) {
	a.items = append(a.items, asmItem{insn: CallRel(0), kind: asmCall, label: label})
}

// LdFunc appends the load of the address of the function that starts at
// label into dst, an LD_IMM64 with source [PseudoFunc] (see [LdFunc]), the
// callback argument of helpers such as bpf_loop. Assemble fills in the
// offset, counted like the one of a call.
func (a *Assembler) LdFunc(dst Register, label string) {
	a.items = append(a.items, asmItem{insn: LdFunc(dst, 0), kind: asmFunc, label: label})
}

// Len returns the number of instructions emitted so far.
func (a *Assembler) Len() int { return len(a.items) }

// invertJump maps a conditional jump opcode to its inverse. JSET has none.
func invertJump(op Opcode) (Opcode, bool) {
	var inv JumpOp
	switch op.JumpOp() {
	case JumpEQ:
		inv = JumpNE
	case JumpNE:
		inv = JumpEQ
	case JumpGT:
		inv = JumpLE
	case JumpLE:
		inv = JumpGT
	case JumpGE:
		inv = JumpLT
	case JumpLT:
		inv = JumpGE
	case JumpSGT:
		inv = JumpSLE
	case JumpSLE:
		inv = JumpSGT
	case JumpSGE:
		inv = JumpSLT
	case JumpSLT:
		inv = JumpSGE
	default:
		return 0, false
	}
	return op&^Opcode(0xf0) | Opcode(inv), true
}

// isCond reports whether op is a conditional jump (64 or 32-bit compare).
func isCond(op Opcode) bool {
	if c := op.Class(); c != ClassJMP && c != ClassJMP32 {
		return false
	}
	switch op.JumpOp() {
	case JumpEQ, JumpGT, JumpGE, JumpSET, JumpNE, JumpSGT, JumpSGE, JumpLT, JumpLE, JumpSLT, JumpSLE:
		return true
	}
	return false
}

func fitsInt16(v int) bool { return v >= math.MinInt16 && v <= math.MaxInt16 }
func fitsInt32(v int) bool { return v >= math.MinInt32 && v <= math.MaxInt32 }

// promotedSlots is the size of a promoted jump.
func promotedSlots(op Opcode) int {
	switch {
	case op == OpJA:
		return 1
	case op.JumpOp() == JumpSET:
		return 3
	}
	return 2
}

// Assemble resolves labels and returns the program. It reports every problem
// it finds, as errors.Join of [*AsmError] values ordered by position; the
// sentinels are [ErrUndefinedLabel], [ErrDuplicateLabel], [ErrJumpRange],
// [ErrUnusedLabel] and [ErrNotJump]. The Assembler is not modified.
func (a *Assembler) Assemble(opts ...AssembleOption) ([]Instruction, error) {
	var cfg asmConfig
	for _, o := range opts {
		o(&cfg)
	}
	n := len(a.items)
	var errs []*AsmError
	fail := func(idx int, label string, err error) {
		errs = append(errs, &AsmError{Index: idx, Label: label, Err: err})
	}

	// Labels. The first definition wins.
	def := make(map[string]int, len(a.labels))
	for _, l := range a.labels {
		if _, dup := def[l.name]; dup {
			fail(l.index, l.name, ErrDuplicateLabel)
			continue
		}
		def[l.name] = l.index
	}

	// Resolve targets (item indexes), -1 when unresolved.
	target := make([]int, n)
	used := make(map[string]bool)
	for i, it := range a.items {
		target[i] = -1
		if it.kind == asmPlain {
			continue
		}
		used[it.label] = true
		if it.kind == asmJump {
			if op := it.insn.Op; !isCond(op) && op != OpJA && op != OpGotol && op != OpMayGoto {
				fail(i, it.label, fmt.Errorf("%w: %v", ErrNotJump, it.insn))
				continue
			}
		}
		t, ok := def[it.label]
		switch {
		case !ok:
			fail(i, it.label, ErrUndefinedLabel)
		case t >= n:
			fail(i, it.label, fmt.Errorf("%w: label marks no instruction (it is after the last one)", ErrUndefinedLabel))
		default:
			target[i] = t
		}
	}
	if cfg.strict {
		for _, l := range a.labels {
			if !used[l.name] && def[l.name] == l.index {
				fail(l.index, l.name, ErrUnusedLabel)
			}
		}
	}

	// Layout with relaxation. promoted[i] is set once a jump needs the long
	// form and stays set.
	promoted := make([]bool, n)
	pos := make([]int, n+1)
	layout := func() {
		p := 0
		for i, it := range a.items {
			pos[i] = p
			switch {
			case promoted[i]:
				p += promotedSlots(it.insn.Op)
			default:
				p += it.insn.Slots()
			}
		}
		pos[n] = p
	}
	if cfg.longJumps {
		for {
			layout()
			changed := false
			for i, it := range a.items {
				if it.kind != asmJump || promoted[i] || target[i] < 0 || it.insn.Op == OpGotol || it.insn.Op == OpMayGoto {
					continue
				}
				if !fitsInt16(pos[target[i]] - (pos[i] + 1)) {
					promoted[i] = true
					changed = true
				}
			}
			if !changed {
				break
			}
		}
	}
	layout()

	// Emit.
	out := make([]Instruction, 0, n)
	type landing struct{ at, want int } // slot of the jump insn, target slot
	var checks []landing
	for i, it := range a.items {
		in := it.insn
		t := target[i]
		if it.kind == asmPlain || t < 0 {
			out = append(out, in)
			continue
		}
		tslot := pos[t]
		switch {
		case it.kind == asmCall || it.kind == asmFunc:
			rel := tslot - (pos[i] + 1)
			if !fitsInt32(rel) {
				fail(i, it.label, fmt.Errorf("%w: call offset %d", ErrJumpRange, rel))
			}
			in.Imm = int32(rel)
			if it.kind == asmFunc {
				in.Imm64 = uint64(uint32(in.Imm))
			}
			checks = append(checks, landing{pos[i], tslot})
			out = append(out, in)
		case in.Op == OpGotol:
			rel := tslot - (pos[i] + 1)
			if !fitsInt32(rel) {
				fail(i, it.label, fmt.Errorf("%w: gotol offset %d", ErrJumpRange, rel))
			}
			in.Imm = int32(rel)
			checks = append(checks, landing{pos[i], tslot})
			out = append(out, in)
		case promoted[i]:
			g := pos[i] + promotedSlots(in.Op) - 1 // slot of the gotol
			rel := tslot - (g + 1)
			if !fitsInt32(rel) {
				fail(i, it.label, fmt.Errorf("%w: gotol offset %d", ErrJumpRange, rel))
			}
			long := Gotol(int32(rel))
			checks = append(checks, landing{g, tslot})
			switch {
			case in.Op == OpJA:
			case in.Op.JumpOp() == JumpSET:
				in.Off = 1
				out = append(out, in, JA(1))
			default:
				inv, _ := invertJump(in.Op)
				in.Op, in.Off = inv, 1
				out = append(out, in)
			}
			out = append(out, long)
		default:
			rel := tslot - (pos[i] + 1)
			if !fitsInt16(rel) {
				fail(i, it.label, fmt.Errorf("%w: offset %d does not fit 16 bits", ErrJumpRange, rel))
			}
			in.Off = int16(rel)
			checks = append(checks, landing{pos[i], tslot})
			out = append(out, in)
		}
	}

	if len(errs) > 0 {
		sort.SliceStable(errs, func(x, y int) bool { return errs[x].Index < errs[y].Index })
		joined := make([]error, len(errs))
		for i, e := range errs {
			joined[i] = e
		}
		return nil, errors.Join(joined...)
	}

	// Assert that every target is the first slot of an instruction.
	start := make([]bool, pos[n]+1)
	p := 0
	for _, in := range out {
		start[p] = true
		p += in.Slots()
	}
	for _, c := range checks {
		if c.want >= pos[n] || !start[c.want] {
			return nil, fmt.Errorf("ebpf: assemble: internal error: jump at slot %d lands on slot %d, not an instruction start", c.at, c.want)
		}
	}
	return out, nil
}
