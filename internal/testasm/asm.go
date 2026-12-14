// Package testasm assembles the uBPF-style assembly dialect used by the
// bpf_conformance test suite (https://github.com/Alan-Jowett/bpf_conformance)
// into [ebpf.Instruction] values.
//
// The dialect is line oriented:
//
//	# comment            (a '#' starts a comment anywhere on a line)
//	label:               (labels sit on their own line)
//	mov %r0, 1           (registers are %r0..%r15, commas are optional)
//	ldxw %r0, [%r1+4]    (memory operands are [%rN], [%rN+off] or [%rN-off])
//	jeq %r1, 0x11, +2    (jump targets are signed offsets in raw slots or labels)
//	lddw %r0, 0x1122334455667788
//	lock fetch add [%r10-8], %r1
//	call local func1     (call [helper] N, call %rN, call local T, call runtime N)
//	exit
//
// Mnemonics: add sub mul div sdiv or and lsh rsh neg mod smod xor mov movsxNM
// arsh with an optional 32 or 64 width suffix (64 is the default), the byte
// swaps le16/32/64, be16/32/64, swap16/32/64 and bswap16/32/64, the loads
// ldxb ldxh ldxw ldxdw ldxsb ldxsh ldxsw and lddw, the stores stb sth stw stdw
// stxb stxh stxw stxdw, the jumps ja ja32 jeq jgt jge jset jne jsgt jsge jlt
// jle jslt jsle (each with an optional 32 suffix), call, exit, and the
// atomics lock [fetch] add|and|or|xor|xchg|cmpxchg with an optional 32 suffix.
//
// Jump offsets and call immediates are in raw 8-byte slot units, so a lddw
// counts as two slots. The first exit is implicitly labelled "exit".
package testasm

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/tehmaze/bpf/ebpf"
)

// Assemble assembles src. Errors carry the 1-based line number. An empty
// source yields an empty program and no error.
func Assemble(src string) ([]ebpf.Instruction, error) {
	a := &assembler{labels: map[string]int{}, lineNo: 1}
	for n, line := range strings.Split(src, "\n") {
		if err := a.line(strings.TrimRight(line, "\r")); err != nil {
			return nil, fmt.Errorf("line %d: %w", n+1, err)
		}
		a.lineNo = n + 2
	}
	if err := a.resolve(); err != nil {
		return nil, err
	}
	return a.prog, nil
}

type fixup struct {
	idx   int    // index in prog
	slot  int    // slot of the instruction
	label string // target label
	line  int
}

type assembler struct {
	prog   []ebpf.Instruction
	slot   int
	labels map[string]int // label -> slot
	fixups []fixup
	lineNo int
	seen   bool // an exit was seen
}

func (a *assembler) emit(i ebpf.Instruction) {
	a.prog = append(a.prog, i)
	a.slot += i.Slots()
}

// tokenize splits a line into operands; whitespace inside [...] is dropped
// and a trailing comma on each token is removed.
func tokenize(line string) []string {
	if i := strings.IndexByte(line, '#'); i >= 0 {
		line = line[:i]
	}
	var b strings.Builder
	depth := 0
	for _, r := range line {
		switch {
		case r == '[':
			depth++
		case r == ']':
			depth--
		case depth > 0 && (r == ' ' || r == '\t'):
			continue
		}
		b.WriteRune(r)
	}
	f := strings.Fields(b.String())
	for i := range f {
		f[i] = strings.TrimSuffix(f[i], ",")
	}
	return f
}

var (
	errOperands = errors.New("invalid number of operands")
)

func (a *assembler) line(line string) error {
	tok := tokenize(line)
	if len(tok) == 0 {
		return nil
	}
	mn, ops := tok[0], tok[1:]
	if label, ok := strings.CutSuffix(mn, ":"); ok {
		if len(ops) != 0 || label == "" {
			return fmt.Errorf("malformed label %q", mn)
		}
		if _, dup := a.labels[label]; dup {
			return fmt.Errorf("duplicate label %q", label)
		}
		a.labels[label] = a.slot
		return nil
	}
	if mn == "exit" && !a.seen {
		a.seen = true
		if _, ok := a.labels["exit"]; !ok {
			a.labels["exit"] = a.slot
		}
	}
	ins, err := a.encode(mn, ops)
	if err != nil {
		return fmt.Errorf("%s: %w", mn, err)
	}
	a.emit(ins)
	return nil
}

func (a *assembler) resolve() error {
	for _, f := range a.fixups {
		target, ok := a.labels[f.label]
		if !ok {
			return fmt.Errorf("line %d: invalid label %q", f.line, f.label)
		}
		d := target - f.slot - 1
		ins := &a.prog[f.idx]
		if ins.Op == ebpf.OpCall || ins.Op == ebpf.OpGotol {
			ins.Imm = int32(d)
			continue
		}
		if d < math.MinInt16 || d > math.MaxInt16 {
			return fmt.Errorf("line %d: jump to %q out of 16-bit range", f.line, f.label)
		}
		ins.Off = int16(d)
	}
	return nil
}

func (a *assembler) encode(mn string, ops []string) (ebpf.Instruction, error) {
	switch mn {
	case "exit":
		return ebpf.Instruction{Op: ebpf.OpExit}, need(ops, 0)
	case "ja", "ja32":
		if err := need(ops, 1); err != nil {
			return ebpf.Instruction{}, err
		}
		ins := ebpf.Instruction{Op: ebpf.OpJA}
		if mn == "ja32" {
			ins.Op = ebpf.OpGotol
		}
		return a.target(ins, ops[0], mn == "ja32")
	case "call":
		return a.call(ops)
	case "lddw":
		if err := need(ops, 2); err != nil {
			return ebpf.Instruction{}, err
		}
		dst, err := reg(ops[0])
		if err != nil {
			return ebpf.Instruction{}, err
		}
		v, err := parseImm64(ops[1])
		if err != nil {
			return ebpf.Instruction{}, err
		}
		return ebpf.Instruction{Op: ebpf.OpLdImm64, Dst: dst, Imm: int32(uint32(v)), Imm64: v}, nil
	case "lock":
		return atomic(ops)
	}
	if ins, ok, err := a.mem(mn, ops); ok {
		return ins, err
	}
	if ins, ok, err := endian(mn, ops); ok {
		return ins, err
	}
	if ins, ok, err := a.jump(mn, ops); ok {
		return ins, err
	}
	if ins, ok, err := alu(mn, ops); ok {
		return ins, err
	}
	return ebpf.Instruction{}, errors.New("invalid mnemonic")
}

func need(ops []string, n int) error {
	if len(ops) != n {
		return fmt.Errorf("%w: have %d, want %d", errOperands, len(ops), n)
	}
	return nil
}

// target fills the jump destination of ins (Off, or Imm when wide) from a
// literal offset or a label.
func (a *assembler) target(ins ebpf.Instruction, s string, wide bool) (ebpf.Instruction, error) {
	if s == "" {
		return ins, errors.New("empty jump target")
	}
	if s[0] == '+' || s[0] == '-' {
		if wide {
			v, err := parseImm32(s)
			ins.Imm = v
			return ins, err
		}
		v, err := parseOff(s)
		ins.Off = v
		return ins, err
	}
	a.fixups = append(a.fixups, fixup{idx: len(a.prog), slot: a.slot, label: s, line: a.lineNo})
	return ins, nil
}

func (a *assembler) call(ops []string) (ebpf.Instruction, error) {
	if len(ops) == 1 {
		ops = []string{"helper", ops[0]}
	}
	if err := need(ops, 2); err != nil {
		return ebpf.Instruction{}, err
	}
	ins := ebpf.Instruction{Op: ebpf.OpCall}
	switch ops[0] {
	case "helper":
		if strings.HasPrefix(ops[1], "%") {
			r, err := reg(ops[1])
			ins.Op |= ebpf.Opcode(ebpf.SourceX)
			ins.Dst = r
			return ins, err
		}
		v, err := parseImm32(ops[1])
		ins.Imm = v
		return ins, err
	case "local":
		ins.Src = ebpf.CallPseudo
		return a.target(ins, ops[1], true)
	case "runtime":
		ins.Src = ebpf.CallKfunc
		v, err := parseImm32(ops[1])
		ins.Imm = v
		return ins, err
	}
	return ins, fmt.Errorf("invalid call mode %q", ops[0])
}

var sizes = map[string]ebpf.Size{"b": ebpf.SizeB, "h": ebpf.SizeH, "w": ebpf.SizeW, "dw": ebpf.SizeDW}

// mem handles ldx*, st* and stx*.
func (a *assembler) mem(mn string, ops []string) (ebpf.Instruction, bool, error) {
	var ins ebpf.Instruction
	var err error
	switch {
	case strings.HasPrefix(mn, "ldxs"):
		sz, ok := sizes[mn[4:]]
		if !ok || sz == ebpf.SizeDW {
			return ins, false, nil
		}
		ins.Op = ebpf.Opcode(ebpf.ClassLDX) | ebpf.Opcode(ebpf.ModeMEMSX) | ebpf.Opcode(sz)
		return ins, true, a.ldx(&ins, ops)
	case strings.HasPrefix(mn, "ldx"):
		sz, ok := sizes[mn[3:]]
		if !ok {
			return ins, false, nil
		}
		ins.Op = ebpf.Opcode(ebpf.ClassLDX) | ebpf.Opcode(ebpf.ModeMEM) | ebpf.Opcode(sz)
		return ins, true, a.ldx(&ins, ops)
	case strings.HasPrefix(mn, "stx"):
		sz, ok := sizes[mn[3:]]
		if !ok {
			return ins, false, nil
		}
		ins.Op = ebpf.Opcode(ebpf.ClassSTX) | ebpf.Opcode(ebpf.ModeMEM) | ebpf.Opcode(sz)
		if err = need(ops, 2); err != nil {
			return ins, true, err
		}
		if ins.Dst, ins.Off, err = memOperand(ops[0]); err != nil {
			return ins, true, err
		}
		ins.Src, err = reg(ops[1])
		return ins, true, err
	case strings.HasPrefix(mn, "st"):
		sz, ok := sizes[mn[2:]]
		if !ok {
			return ins, false, nil
		}
		ins.Op = ebpf.Opcode(ebpf.ClassST) | ebpf.Opcode(ebpf.ModeMEM) | ebpf.Opcode(sz)
		if err = need(ops, 2); err != nil {
			return ins, true, err
		}
		if ins.Dst, ins.Off, err = memOperand(ops[0]); err != nil {
			return ins, true, err
		}
		ins.Imm, err = parseImm32(ops[1])
		return ins, true, err
	}
	return ins, false, nil
}

func (a *assembler) ldx(ins *ebpf.Instruction, ops []string) error {
	if err := need(ops, 2); err != nil {
		return err
	}
	var err error
	if ins.Dst, err = reg(ops[0]); err != nil {
		return err
	}
	ins.Src, ins.Off, err = memOperand(ops[1])
	return err
}

func atomic(ops []string) (ebpf.Instruction, error) {
	ins := ebpf.Instruction{}
	fetch := false
	if len(ops) > 0 && ops[0] == "fetch" {
		fetch, ops = true, ops[1:]
	}
	if len(ops) == 0 {
		return ins, fmt.Errorf("%w: lock needs an operation", errOperands)
	}
	name, wide := ops[0], true
	if n, ok := strings.CutSuffix(name, "32"); ok {
		name, wide = n, false
	}
	var imm ebpf.AtomicOp
	switch name {
	case "add":
		imm = ebpf.AtomicAdd
	case "or":
		imm = ebpf.AtomicOr
	case "and":
		imm = ebpf.AtomicAnd
	case "xor":
		imm = ebpf.AtomicXor
	case "xchg":
		imm, fetch = ebpf.AtomicXchg, false
	case "cmpxchg":
		imm, fetch = ebpf.AtomicCmpXchg, false
	default:
		return ins, fmt.Errorf("invalid atomic operation %q", ops[0])
	}
	if fetch {
		imm |= ebpf.AtomicFetch
	}
	if err := need(ops[1:], 2); err != nil {
		return ins, fmt.Errorf("lock: %w", err)
	}
	sz := ebpf.SizeDW
	if !wide {
		sz = ebpf.SizeW
	}
	ins.Op = ebpf.Opcode(ebpf.ClassSTX) | ebpf.Opcode(ebpf.ModeATOMIC) | ebpf.Opcode(sz)
	ins.Imm = int32(imm)
	var err error
	if ins.Dst, ins.Off, err = memOperand(ops[1]); err != nil {
		return ins, err
	}
	ins.Src, err = reg(ops[2])
	return ins, err
}

func endian(mn string, ops []string) (ebpf.Instruction, bool, error) {
	var ins ebpf.Instruction
	for _, p := range []string{"bswap", "swap", "le", "be"} {
		w, ok := strings.CutPrefix(mn, p)
		if !ok {
			continue
		}
		bits, err := strconv.Atoi(w)
		if err != nil || (bits != 16 && bits != 32 && bits != 64) {
			return ins, false, nil
		}
		switch p {
		case "le":
			ins.Op = ebpf.Opcode(ebpf.ClassALU) | ebpf.Opcode(ebpf.ALUEnd) | ebpf.Opcode(ebpf.SourceK)
		case "be":
			ins.Op = ebpf.Opcode(ebpf.ClassALU) | ebpf.Opcode(ebpf.ALUEnd) | ebpf.Opcode(ebpf.SourceX)
		default:
			ins.Op = ebpf.Opcode(ebpf.ClassALU64) | ebpf.Opcode(ebpf.ALUEnd) | ebpf.Opcode(ebpf.SourceK)
		}
		ins.Imm = int32(bits)
		if err := need(ops, 1); err != nil {
			return ins, true, err
		}
		ins.Dst, err = reg(ops[0])
		return ins, true, err
	}
	return ins, false, nil
}

var aluOps = map[string]ebpf.ALUOp{
	"add": ebpf.ALUAdd, "sub": ebpf.ALUSub, "mul": ebpf.ALUMul, "div": ebpf.ALUDiv, "sdiv": ebpf.ALUDiv,
	"or": ebpf.ALUOr, "and": ebpf.ALUAnd, "lsh": ebpf.ALULsh, "rsh": ebpf.ALURsh, "neg": ebpf.ALUNeg,
	"mod": ebpf.ALUMod, "smod": ebpf.ALUMod, "xor": ebpf.ALUXor, "mov": ebpf.ALUMov, "arsh": ebpf.ALUArsh,
}

func alu(mn string, ops []string) (ebpf.Instruction, bool, error) {
	var ins ebpf.Instruction
	class, base := ebpf.ClassALU64, mn
	if b, ok := strings.CutSuffix(mn, "32"); ok {
		class, base = ebpf.ClassALU, b
	} else if b, ok := strings.CutSuffix(mn, "64"); ok {
		base = b
	}
	if rest, ok := strings.CutPrefix(base, "movsx"); ok {
		// movsx<from>: the width suffix was already split off above, but
		// "movsx3264" leaves "movsx32" and "movsx832" leaves "movsx8".
		from, err := strconv.Atoi(rest)
		if err != nil || base == mn || (from != 8 && from != 16 && from != 32) || (from == 32 && class == ebpf.ClassALU) {
			return ins, false, nil
		}
		ins.Op = ebpf.Opcode(class) | ebpf.Opcode(ebpf.ALUMov) | ebpf.Opcode(ebpf.SourceX)
		ins.Off = int16(from)
		if err := need(ops, 2); err != nil {
			return ins, true, err
		}
		if !strings.HasPrefix(ops[1], "%") {
			return ins, true, errors.New("movsx needs a register source")
		}
		ins.Dst, err = reg(ops[0])
		if err != nil {
			return ins, true, err
		}
		ins.Src, err = reg(ops[1])
		return ins, true, err
	}
	op, ok := aluOps[base]
	if !ok {
		return ins, false, nil
	}
	ins.Op = ebpf.Opcode(class) | ebpf.Opcode(op)
	if base == "sdiv" || base == "smod" {
		ins.Off = 1
	}
	var err error
	if op == ebpf.ALUNeg {
		if err = need(ops, 1); err != nil {
			return ins, true, err
		}
		ins.Dst, err = reg(ops[0])
		return ins, true, err
	}
	if err = need(ops, 2); err != nil {
		return ins, true, err
	}
	if ins.Dst, err = reg(ops[0]); err != nil {
		return ins, true, err
	}
	if strings.HasPrefix(ops[1], "%") {
		ins.Op |= ebpf.Opcode(ebpf.SourceX)
		ins.Src, err = reg(ops[1])
		return ins, true, err
	}
	ins.Imm, err = parseImm32(ops[1])
	return ins, true, err
}

var jumpOps = map[string]ebpf.JumpOp{
	"jeq": ebpf.JumpEQ, "jgt": ebpf.JumpGT, "jge": ebpf.JumpGE, "jset": ebpf.JumpSET, "jne": ebpf.JumpNE,
	"jsgt": ebpf.JumpSGT, "jsge": ebpf.JumpSGE, "jlt": ebpf.JumpLT, "jle": ebpf.JumpLE,
	"jslt": ebpf.JumpSLT, "jsle": ebpf.JumpSLE,
}

func (a *assembler) jump(mn string, ops []string) (ebpf.Instruction, bool, error) {
	var ins ebpf.Instruction
	class, base := ebpf.ClassJMP, mn
	if b, ok := strings.CutSuffix(mn, "32"); ok {
		class, base = ebpf.ClassJMP32, b
	}
	op, ok := jumpOps[base]
	if !ok {
		return ins, false, nil
	}
	ins.Op = ebpf.Opcode(class) | ebpf.Opcode(op)
	if err := need(ops, 3); err != nil {
		return ins, true, err
	}
	var err error
	if ins.Dst, err = reg(ops[0]); err != nil {
		return ins, true, err
	}
	if strings.HasPrefix(ops[1], "%") {
		ins.Op |= ebpf.Opcode(ebpf.SourceX)
		if ins.Src, err = reg(ops[1]); err != nil {
			return ins, true, err
		}
	} else if ins.Imm, err = parseImm32(ops[1]); err != nil {
		return ins, true, err
	}
	ins, err = a.target(ins, ops[2], false)
	return ins, true, err
}

func reg(s string) (ebpf.Register, error) {
	n, ok := strings.CutPrefix(s, "%r")
	if ok {
		if v, err := strconv.Atoi(n); err == nil && v >= 0 && v <= 15 && n == strconv.Itoa(v) {
			return ebpf.Register(v), nil
		}
	}
	return 0, fmt.Errorf("invalid register %q", s)
}

// memOperand parses [%rN], [%rN+off] and [%rN-off].
func memOperand(s string) (ebpf.Register, int16, error) {
	if len(s) < 2 || s[0] != '[' || s[len(s)-1] != ']' {
		return 0, 0, fmt.Errorf("invalid memory operand %q", s)
	}
	in := s[1 : len(s)-1]
	i := strings.IndexAny(in, "+-")
	if i < 0 {
		r, err := reg(in)
		return r, 0, err
	}
	r, err := reg(in[:i])
	if err != nil {
		return 0, 0, err
	}
	off, err := parseOff(in[i:])
	return r, off, err
}

func splitSign(s string) (neg bool, rest string) {
	switch {
	case strings.HasPrefix(s, "-"):
		return true, s[1:]
	case strings.HasPrefix(s, "+"):
		return false, s[1:]
	}
	return false, s
}

func parseMag(s string) (uint64, error) {
	if h, ok := strings.CutPrefix(s, "0x"); ok {
		return strconv.ParseUint(h, 16, 64)
	}
	if h, ok := strings.CutPrefix(s, "0X"); ok {
		return strconv.ParseUint(h, 16, 64)
	}
	return strconv.ParseUint(s, 10, 64)
}

// parseImm32 accepts signed decimal, or hex up to 0xffffffff; the result is
// the field value as a signed 32-bit number.
func parseImm32(s string) (int32, error) {
	neg, m := splitSign(s)
	v, err := parseMag(m)
	if err != nil {
		return 0, fmt.Errorf("invalid immediate %q", s)
	}
	if neg {
		if v > 1<<31 {
			return 0, fmt.Errorf("immediate out of 32-bit range: %s", s)
		}
		return int32(-int64(v)), nil
	}
	hexa := strings.HasPrefix(m, "0x") || strings.HasPrefix(m, "0X")
	if v > math.MaxUint32 || (!hexa && v > math.MaxInt32) {
		return 0, fmt.Errorf("immediate out of 32-bit range: %s", s)
	}
	return int32(uint32(v)), nil
}

// parseOff accepts a signed decimal, or hex up to 0xffff, as a 16-bit offset.
func parseOff(s string) (int16, error) {
	neg, m := splitSign(s)
	v, err := parseMag(m)
	if err != nil {
		return 0, fmt.Errorf("invalid offset %q", s)
	}
	if neg {
		if v > 1<<15 {
			return 0, fmt.Errorf("offset out of 16-bit range: %s", s)
		}
		return int16(-int64(v)), nil
	}
	hexa := strings.HasPrefix(m, "0x") || strings.HasPrefix(m, "0X")
	if v > math.MaxUint16 || (!hexa && v > math.MaxInt16) {
		return 0, fmt.Errorf("offset out of 16-bit range: %s", s)
	}
	return int16(uint16(v)), nil
}

// parseImm64 accepts hex or unsigned decimal up to 64 bits, or signed decimal.
func parseImm64(s string) (uint64, error) {
	neg, m := splitSign(s)
	v, err := parseMag(m)
	if err != nil {
		return 0, fmt.Errorf("invalid 64-bit immediate %q", s)
	}
	if neg {
		return -v, nil
	}
	return v, nil
}
