package ebpf

import (
	"fmt"
	"strconv"
)

// String returns the register name, such as "r0" or "r10".
func (r Register) String() string { return "r" + strconv.Itoa(int(r)) }

// wreg names the 32-bit view of a register, such as "w3".
func wreg(r Register) string { return "w" + strconv.Itoa(int(r)) }

// hex formats v like llvm-objdump --print-imm-hex: "0x10" or "-0x10".
func hex(v int64) string {
	if v < 0 {
		return "-0x" + strconv.FormatUint(uint64(-v), 16) // -MinInt64 wraps to the right magnitude
	}
	return "0x" + strconv.FormatUint(uint64(v), 16)
}

// shex is like hex but always carries a sign, as used for jump offsets.
func shex(v int64) string {
	if v < 0 {
		return hex(v)
	}
	return "+" + hex(v)
}

// String renders the instruction in the LLVM BPF assembler syntax exactly as
// llvm-objdump -d --print-imm-hex prints it, without the "<label>" suffix on
// jumps. Immediates and offsets are hexadecimal; jump targets are relative
// raw-slot offsets such as "goto +0x3".
//
// Instructions that LLVM cannot disassemble are rendered as
// "<invalid opcode 0x.. ...>".
func (i Instruction) String() string {
	if s, ok := i.format(); ok {
		return s
	}
	return fmt.Sprintf("<invalid opcode %#02x dst=%d src=%d off=%d imm=%d>", uint8(i.Op), i.Dst, i.Src, i.Off, i.Imm)
}

func (i Instruction) format() (string, bool) {
	switch i.Op.Class() {
	case ClassLD:
		return i.formatLD()
	case ClassLDX:
		return i.formatLDX()
	case ClassST:
		return i.formatST()
	case ClassSTX:
		return i.formatSTX()
	case ClassALU, ClassALU64:
		return i.formatALU()
	default:
		return i.formatJump()
	}
}

var sizeBits = map[Size]string{SizeW: "32", SizeH: "16", SizeB: "8", SizeDW: "64"}

// mem renders "(rN + 0xOFF)".
func mem(r Register, off int16) string {
	if off < 0 {
		return "(" + r.String() + " - " + hex(-int64(off)) + ")"
	}
	return "(" + r.String() + " + " + hex(int64(off)) + ")"
}

// vreg names r in the width implied by size: 64-bit accesses use rN.
func vreg(r Register, sz Size) string {
	if sz == SizeDW {
		return r.String()
	}
	return wreg(r)
}

func (i Instruction) formatLD() (string, bool) {
	sz := i.Op.Size()
	switch i.Op.Mode() {
	case ModeIMM:
		if sz != SizeDW {
			return "", false
		}
		if i.Src != 0 {
			return fmt.Sprintf("ld_pseudo\t%s, %s, %s", i.Dst, hex(int64(i.Src)), hex(int64(i.Imm))), true
		}
		return fmt.Sprintf("%s = %s ll", i.Dst, hex(int64(i.Imm64))), true
	case ModeABS:
		if sz == SizeDW {
			return "", false
		}
		return fmt.Sprintf("r0 = *(u%s *)skb[%s]", sizeBits[sz], hex(int64(i.Imm))), true
	case ModeIND:
		if sz == SizeDW {
			return "", false
		}
		return fmt.Sprintf("r0 = *(u%s *)skb[%s]", sizeBits[sz], i.Src), true
	}
	return "", false
}

func (i Instruction) formatLDX() (string, bool) {
	sz := i.Op.Size()
	switch i.Op.Mode() {
	case ModeMEM:
		return fmt.Sprintf("%s = *(u%s *)%s", vreg(i.Dst, sz), sizeBits[sz], mem(i.Src, i.Off)), true
	case ModeMEMSX:
		if sz == SizeDW {
			return "", false
		}
		return fmt.Sprintf("%s = *(s%s *)%s", i.Dst, sizeBits[sz], mem(i.Src, i.Off)), true
	}
	return "", false
}

func (i Instruction) formatST() (string, bool) {
	if i.Op.Mode() != ModeMEM {
		return "", false
	}
	sz := i.Op.Size()
	return fmt.Sprintf("*(u%s *)%s = %s", sizeBits[sz], mem(i.Dst, i.Off), hex(int64(i.Imm))), true
}

func (i Instruction) formatSTX() (string, bool) {
	sz := i.Op.Size()
	switch i.Op.Mode() {
	case ModeMEM:
		return fmt.Sprintf("*(u%s *)%s = %s", sizeBits[sz], mem(i.Dst, i.Off), vreg(i.Src, sz)), true
	case ModeATOMIC:
		return i.formatAtomic()
	}
	return "", false
}

func (i Instruction) formatAtomic() (string, bool) {
	sz := i.Op.Size()
	bits := sizeBits[sz]
	src := vreg(i.Src, sz)
	switch AtomicOp(i.Imm) {
	case AtomicLoadAcq:
		return fmt.Sprintf("%s = load_acquire((u%s *)%s)", vreg(i.Dst, sz), bits, mem(i.Src, i.Off)), true
	case AtomicStoreRel:
		return fmt.Sprintf("store_release((u%s *)%s, %s)", bits, mem(i.Dst, i.Off), src), true
	}
	if sz != SizeW && sz != SizeDW {
		return "", false
	}
	switch op := AtomicOp(i.Imm); op {
	case AtomicAdd, AtomicOr, AtomicAnd, AtomicXor:
		sym := map[AtomicOp]string{AtomicAdd: "+=", AtomicOr: "|=", AtomicAnd: "&=", AtomicXor: "^="}[op]
		return fmt.Sprintf("lock *(u%s *)%s %s %s", bits, mem(i.Dst, i.Off), sym, src), true
	case AtomicAdd | AtomicFetch, AtomicOr | AtomicFetch, AtomicAnd | AtomicFetch, AtomicXor | AtomicFetch:
		name := map[AtomicOp]string{AtomicAdd: "add", AtomicOr: "or", AtomicAnd: "and", AtomicXor: "xor"}[op&^AtomicFetch]
		return fmt.Sprintf("%s = atomic_fetch_%s((u%s *)%s, %s)", src, name, bits, mem(i.Dst, i.Off), src), true
	case AtomicXchg:
		fn := "xchg_64"
		if sz == SizeW {
			fn = "xchg32_32"
		}
		return fmt.Sprintf("%s = %s(%s, %s)", src, fn, memAddr(i.Dst, i.Off), src), true
	case AtomicCmpXchg:
		fn, r0 := "cmpxchg_64", "r0"
		if sz == SizeW {
			fn, r0 = "cmpxchg32_32", "w0"
		}
		return fmt.Sprintf("%s = %s(%s, %s, %s)", r0, fn, memAddr(i.Dst, i.Off), r0, src), true
	}
	return "", false
}

// memAddr renders "rN + 0xOFF" without parentheses.
func memAddr(r Register, off int16) string {
	m := mem(r, off)
	return m[1 : len(m)-1]
}

var aluSym = map[ALUOp]string{
	ALUAdd: "+=", ALUSub: "-=", ALUMul: "*=", ALUDiv: "/=", ALUOr: "|=", ALUAnd: "&=",
	ALULsh: "<<=", ALURsh: ">>=", ALUMod: "%=", ALUXor: "^=", ALUMov: "=", ALUArsh: "s>>=",
}

func (i Instruction) formatALU() (string, bool) {
	is64 := i.Op.Class() == ClassALU64
	reg := func(r Register) string {
		if is64 {
			return r.String()
		}
		return wreg(r)
	}
	op := i.Op.ALUOp()
	switch op {
	case ALUNeg:
		return fmt.Sprintf("%s = -%s", reg(i.Dst), reg(i.Dst)), true
	case ALUEnd:
		if i.Imm != 16 && i.Imm != 32 && i.Imm != 64 {
			return "", false
		}
		var name string
		switch {
		case is64 && i.Op.Source() == SourceK:
			name = "bswap"
		case !is64 && i.Op.Source() == SourceK:
			name = "le"
		case !is64:
			name = "be"
		default:
			return "", false
		}
		return fmt.Sprintf("%s = %s%d %s", i.Dst, name, i.Imm, i.Dst), true
	}
	sym, ok := aluSym[op]
	if !ok {
		return "", false
	}
	if op == ALUMov && is64 && i.Off == AddrSpaceCastOff && i.Op.Source() == SourceX {
		return fmt.Sprintf("%s = addr_space_cast(%s, %s, %s)", i.Dst, i.Src, hex(int64(uint16(uint32(i.Imm)>>16))), hex(int64(uint16(i.Imm)))), true
	}
	signed := i.Off == 1 && (op == ALUDiv || op == ALUMod)
	if signed {
		sym = "s" + sym
	}
	var rhs string
	if i.Op.Source() == SourceX {
		rhs = reg(i.Src)
		if op == ALUMov && i.Off != 0 {
			switch i.Off {
			case 8, 16, 32:
				rhs = fmt.Sprintf("(s%d)%s", i.Off, rhs)
			default:
				return "", false
			}
		}
	} else {
		rhs = hex(int64(i.Imm))
	}
	return fmt.Sprintf("%s %s %s", reg(i.Dst), sym, rhs), true
}

var jumpSym = map[JumpOp]string{
	JumpEQ: "==", JumpGT: ">", JumpGE: ">=", JumpSET: "&", JumpNE: "!=",
	JumpSGT: "s>", JumpSGE: "s>=", JumpLT: "<", JumpLE: "<=", JumpSLT: "s<", JumpSLE: "s<=",
}

func (i Instruction) formatJump() (string, bool) {
	is64 := i.Op.Class() == ClassJMP
	op := i.Op.JumpOp()
	switch op {
	case JumpA:
		if i.Op.Source() != SourceK {
			if is64 {
				return "gotox " + i.Dst.String(), true
			}
			return "", false
		}
		if is64 {
			return "goto " + shex(int64(i.Off)), true
		}
		return "gotol " + shex(int64(i.Imm)), true
	case JumpCALL:
		if !is64 || i.Op.Source() != SourceK {
			return "", false
		}
		return "call " + hex(int64(i.Imm)), true
	case JumpEXIT:
		if !is64 || i.Op.Source() != SourceK {
			return "", false
		}
		return "exit", true
	case JumpCOND:
		if !is64 || i.Op.Source() != SourceK {
			return "", false
		}
		return "may_goto " + shex(int64(i.Off)), true
	}
	sym, ok := jumpSym[op]
	if !ok {
		return "", false
	}
	reg := Register.String
	if !is64 {
		reg = wreg
	}
	var rhs string
	if i.Op.Source() == SourceX {
		rhs = reg(i.Src)
	} else {
		rhs = hex(int64(i.Imm))
	}
	return fmt.Sprintf("if %s %s %s goto %s", reg(i.Dst), sym, rhs, shex(int64(i.Off))), true
}
