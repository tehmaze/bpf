package main

import (
	"bytes"
	"fmt"
	"go/format"
	"log"
	"os"
)

// entry is one named opcode.
type entry struct {
	name string // Go identifier
	expr string // composition of the typed constants; empty for existing constants
	doc  string // description following "<name> is "
	asm  string // concrete LLVM assembler line for llvm-mc and the String test
}

// bld is one Instruction builder function.
type bld struct {
	name   string // Go identifier
	op     string // Opcode constant used
	params string // parameter list
	body   string // extra Instruction fields after Op
	doc    string // description following "<name> returns "
	args   string // example call arguments, with package qualifiers
	asm    string // LLVM assembler line for the example call
	noLLVM bool   // LLVM cannot assemble it; hand-written test instead
}

type aluOp struct {
	name, konst, sym string
	note             string // extra doc for K and X forms
	noteX            string // extra doc for the X form only
}

var aluOps = []aluOp{
	{"Add", "ALUAdd", "+=", "", ""},
	{"Sub", "ALUSub", "-=", "", ""},
	{"Mul", "ALUMul", "*=", "", ""},
	{"Div", "ALUDiv", "/=", "With Off set to 1 it is signed division (sdiv, \"s/=\").", ""},
	{"Or", "ALUOr", "|=", "", ""},
	{"And", "ALUAnd", "&=", "", ""},
	{"Lsh", "ALULsh", "<<=", "", ""},
	{"Rsh", "ALURsh", ">>=", "", ""},
	{"Mod", "ALUMod", "%=", "With Off set to 1 it is signed modulo (smod, \"s%=\").", ""},
	{"Xor", "ALUXor", "^=", "", ""},
	{"Mov", "ALUMov", "=", "", "With Off set to 8, 16 or 32 it is a sign-extending move (movsx)."},
	{"Arsh", "ALUArsh", "s>>=", "", ""},
}

type jmpOp struct{ name, konst, sym string }

var jmpOps = []jmpOp{
	{"Jeq", "JumpEQ", "=="},
	{"Jgt", "JumpGT", ">"},
	{"Jge", "JumpGE", ">="},
	{"Jset", "JumpSET", "&"},
	{"Jne", "JumpNE", "!="},
	{"Jsgt", "JumpSGT", "s>"},
	{"Jsge", "JumpSGE", "s>="},
	{"Jlt", "JumpLT", "<"},
	{"Jle", "JumpLE", "<="},
	{"Jslt", "JumpSLT", "s<"},
	{"Jsle", "JumpSLE", "s<="},
}

type size struct {
	name, konst, bits string
}

var sizes = []size{
	{"B", "SizeB", "8"},
	{"H", "SizeH", "16"},
	{"W", "SizeW", "32"},
	{"DW", "SizeDW", "64"},
}

func comp(class, op, src string) string {
	e := "Opcode(" + class + ") | Opcode(" + op + ")"
	if src != "" {
		e += " | Opcode(" + src + ")"
	}
	return e
}

// group is a named set of entries, kept for the summary and the comments.
type group struct {
	title   string
	entries []entry
}

var blds []bld

func addB(name, op, params, body, doc, args, asm string) {
	blds = append(blds, bld{name: name, op: op, params: params, body: body, doc: doc, args: args, asm: asm})
}

func build() []group {
	var alu, endian, jmp, mem []entry

	for _, o := range aluOps {
		for _, w := range []struct{ bits, class, reg string }{
			{"64", "ClassALU64", "r"}, {"32", "ClassALU", "w"},
		} {
			for _, s := range []struct{ suffix, src, srcConst, rhs, rhsAsm string }{
				{"Imm", "imm", "SourceK", "imm", "5"},
				{"Reg", w.reg + "S", "SourceX", "", w.reg + "2"},
			} {
				rhs := s.rhs
				if s.suffix == "Reg" {
					rhs = w.reg + "S"
				}
				doc := fmt.Sprintf("%q.", fmt.Sprintf("%sD %s %s", w.reg, o.sym, rhs))
				if o.note != "" {
					doc += " " + o.note
				}
				if s.suffix == "Reg" && o.noteX != "" {
					doc += " " + o.noteX
				}
				bname := o.name + w.bits + s.suffix
				bdoc := fmt.Sprintf("the instruction %q ([Op%s]).", fmt.Sprintf("%sD %s %s", w.reg, o.sym, rhs), bname)
				if s.suffix == "Imm" {
					addB(bname, "Op"+bname, "dst Register, imm int32", "Dst: dst, Imm: imm", bdoc,
						"ebpf.R3, -7", fmt.Sprintf("%s3 %s -7", w.reg, o.sym))
				} else {
					addB(bname, "Op"+bname, "dst, src Register", "Dst: dst, Src: src", bdoc,
						"ebpf.R3, ebpf.R7", fmt.Sprintf("%s3 %s %s7", w.reg, o.sym, w.reg))
					if o.name == "Mov" {
						addB("MovSX"+w.bits, "Op"+bname, "dst, src Register, bits int16", "Dst: dst, Src: src, Off: bits",
							fmt.Sprintf("the sign-extending move %q ([Op%s] with Off set to bits, 8, 16 or 32).", w.reg+"D = (sN)"+w.reg+"S", bname),
							"ebpf.R3, ebpf.R7, 8", fmt.Sprintf("%s3 = (s8)%s7", w.reg, w.reg))
					}
				}
				if o.name == "Div" || o.name == "Mod" {
					sn := "S" + o.name
					ssym := "s" + o.sym
					if s.suffix == "Imm" {
						addB(sn+w.bits+"Imm", "Op"+bname, "dst Register, imm int32", "Dst: dst, Off: 1, Imm: imm",
							fmt.Sprintf("the signed instruction %q ([Op%s] with Off set to 1).", w.reg+"D "+ssym+" imm", bname),
							"ebpf.R3, -7", fmt.Sprintf("%s3 %s -7", w.reg, ssym))
					} else {
						addB(sn+w.bits+"Reg", "Op"+bname, "dst, src Register", "Dst: dst, Src: src, Off: 1",
							fmt.Sprintf("the signed instruction %q ([Op%s] with Off set to 1).", w.reg+"D "+ssym+" "+w.reg+"S", bname),
							"ebpf.R3, ebpf.R7", fmt.Sprintf("%s3 %s %s7", w.reg, ssym, w.reg))
					}
				}
				alu = append(alu, entry{
					name: "Op" + o.name + w.bits + s.suffix,
					expr: comp(w.class, o.konst, s.srcConst),
					doc:  doc,
					asm:  fmt.Sprintf("%s1 %s %s", w.reg, o.sym, s.rhsAsm),
				})
			}
		}
	}
	alu = append(alu,
		entry{"OpNeg64", comp("ClassALU64", "ALUNeg", "SourceK"), `"rD = -rD".`, "r1 = -r1"},
		entry{"OpNeg32", comp("ClassALU", "ALUNeg", "SourceK"), `"wD = -wD".`, "w1 = -w1"},
	)

	addB("Neg64", "OpNeg64", "dst Register", "Dst: dst", `the instruction "rD = -rD" ([OpNeg64]).`, "ebpf.R3", "r3 = -r3")
	addB("Neg32", "OpNeg32", "dst Register", "Dst: dst", `the instruction "wD = -wD" ([OpNeg32]).`, "ebpf.R3", "w3 = -w3")
	addB("Le", "OpLe", "dst Register, width int32", "Dst: dst, Imm: width", `the conversion of dst to little endian ([OpLe]); width is 16, 32 or 64.`, "ebpf.R3, 32", "r3 = le32 r3")
	addB("Be", "OpBe", "dst Register, width int32", "Dst: dst, Imm: width", `the conversion of dst to big endian ([OpBe]); width is 16, 32 or 64.`, "ebpf.R3, 16", "r3 = be16 r3")
	addB("Bswap", "OpBswap", "dst Register, width int32", "Dst: dst, Imm: width", `the unconditional byte swap of dst ([OpBswap]); width is 16, 32 or 64.`, "ebpf.R3, 64", "r3 = bswap64 r3")
	endian = append(endian,
		entry{"OpLe", comp("ClassALU", "ALUEnd", "SourceK"),
			`"rD = le16 rD", "rD = le32 rD" or "rD = le64 rD": convert to little endian. Imm holds the width in bits.`, "r1 = le16 r1"},
		entry{"OpBe", comp("ClassALU", "ALUEnd", "SourceX"),
			`"rD = be16 rD", "rD = be32 rD" or "rD = be64 rD": convert to big endian. Imm holds the width in bits.`, "r1 = be16 r1"},
		entry{"OpBswap", comp("ClassALU64", "ALUEnd", "SourceK"),
			`"rD = bswap16 rD", "rD = bswap32 rD" or "rD = bswap64 rD": unconditional byte swap. Imm holds the width in bits.`, "r1 = bswap64 r1"},
	)

	for _, j := range jmpOps {
		for _, w := range []struct{ bits, class, reg string }{
			{"", "ClassJMP", "r"}, {"32", "ClassJMP32", "w"},
		} {
			for _, s := range []struct{ suffix, srcConst, doc, asm string }{
				{"Imm", "SourceK", "imm", "5"},
				{"Reg", "SourceX", w.reg + "S", w.reg + "2"},
			} {
				jname := j.name + w.bits + s.suffix
				jdoc := fmt.Sprintf("the instruction %q ([Op%s]); off is in 8-byte slots.", fmt.Sprintf("if %sD %s %s goto +off", w.reg, j.sym, s.doc), jname)
				if s.suffix == "Imm" {
					addB(jname, "Op"+jname, "dst Register, imm int32, off int16", "Dst: dst, Off: off, Imm: imm", jdoc,
						"ebpf.R3, -7, 5", fmt.Sprintf("if %s3 %s -7 goto +5", w.reg, j.sym))
				} else {
					addB(jname, "Op"+jname, "dst, src Register, off int16", "Dst: dst, Src: src, Off: off", jdoc,
						"ebpf.R3, ebpf.R7, -3", fmt.Sprintf("if %s3 %s %s7 goto -3", w.reg, j.sym, w.reg))
				}
				jmp = append(jmp, entry{
					name: "Op" + j.name + w.bits + s.suffix,
					expr: comp(w.class, j.konst, s.srcConst),
					doc:  fmt.Sprintf("%q.", fmt.Sprintf("if %sD %s %s goto +off", w.reg, j.sym, s.doc)),
					asm:  fmt.Sprintf("if %s1 %s %s goto +1", w.reg, j.sym, s.asm),
				})
			}
		}
	}

	jmp = append(jmp,
		entry{"OpMayGoto", comp("ClassJMP", "JumpCOND", ""), `"may_goto +off": jump if the hidden loop counter of the frame is exhausted, else decrement it.`, "may_goto +1"},
		entry{"OpGotox", comp("ClassJMP", "JumpA", "SourceX"), `"gotox rD": jump to the instruction whose address is in dst, a pointer loaded from a jump table map.`, "gotox r1"},
	)

	addB("JA", "OpJA", "off int16", "Off: off", `the unconditional jump "goto +off" ([OpJA]); off is in 8-byte slots.`, "5", "goto +5")
	addB("Gotol", "OpGotol", "off int32", "Imm: off", `the unconditional long jump "gotol +off" ([OpGotol]); off is in 8-byte slots.`, "-300", "gotol -300")
	addB("MayGoto", "OpMayGoto", "off int16", "Off: off", `the bounded-loop escape "may_goto +off" ([OpMayGoto]); off is in 8-byte slots.`, "5", "may_goto +5")
	addB("Gotox", "OpGotox", "dst Register", "Dst: dst", `the indirect jump "gotox rD" ([OpGotox]) to the instruction whose address dst holds.`, "ebpf.R3", "gotox r3")
	addB("AddrSpaceCast", "OpMov64Reg", "dst, src Register, dstSpace, srcSpace uint16", "Dst: dst, Src: src, Off: AddrSpaceCastOff, Imm: int32(uint32(dstSpace)<<16 | uint32(srcSpace))",
		`the address space cast "rD = addr_space_cast(rS, dstSpace, srcSpace)" ([OpMov64Reg] with Off [AddrSpaceCastOff]). Only the spaces 0 and 1 are defined.`,
		"ebpf.R3, ebpf.R7, 0, 1", "r3 = addr_space_cast(r7, 0, 1)")
	addB("Exit", "OpExit", "", "", `the instruction "exit" ([OpExit]).`, "", "exit")
	addB("CallImm", "OpCall", "helper int32", "Imm: helper", `a call of the kernel helper with ID helper ([OpCall] with Src [CallHelper]).`, "42", "call 42")
	blds = append(blds, bld{name: "CallRel", op: "OpCall", params: "off int32", body: "Src: CallPseudo, Imm: off",
		doc: `a bpf-to-bpf call of the function off 8-byte slots away ([OpCall] with Src [CallPseudo]).`, args: "-5", noLLVM: true})
	addB("LdImm64", "OpLdImm64", "dst Register, imm uint64", "Dst: dst, Imm: int32(uint32(imm)), Imm64: imm",
		`the 16-byte instruction "rD = imm ll" ([OpLdImm64]). Imm holds the low 32 bits of imm, as [Decode] leaves it.`,
		"ebpf.R3, 0x123456789abcdef0", "r3 = 0x123456789abcdef0 ll")
	blds = append(blds, bld{name: "LdMapFD", op: "OpLdImm64", params: "dst Register, mapIndex int32",
		body: "Dst: dst, Src: PseudoMapFD, Imm: mapIndex, Imm64: uint64(uint32(mapIndex))",
		doc:  `the 16-byte load of the handle of map mapIndex ([OpLdImm64] with Src [PseudoMapFD]).`, args: "ebpf.R3, 2", noLLVM: true})
	blds = append(blds, bld{name: "LdMapValue", op: "OpLdImm64", params: "dst Register, mapIndex int32, off uint32",
		body: "Dst: dst, Src: PseudoMapValue, Imm: mapIndex, Imm64: uint64(off)<<32 | uint64(uint32(mapIndex))",
		doc:  `the 16-byte load of the address of the value of map mapIndex at byte offset off ([OpLdImm64] with Src [PseudoMapValue]). The offset travels in the second slot's immediate.`,
		args: "ebpf.R3, 2, 16", noLLVM: true})

	blds = append(blds, bld{name: "LdFunc", op: "OpLdImm64", params: "dst Register, off int32",
		body: "Dst: dst, Src: PseudoFunc, Imm: off, Imm64: uint64(uint32(off))",
		doc:  `the 16-byte load of the address of the function off 8-byte slots after the next instruction ([OpLdImm64] with Src [PseudoFunc]), the callback argument of helpers such as bpf_loop.`,
		args: "ebpf.R3, 5", noLLVM: true})

	for _, s := range sizes {
		_, a := ldxAsm(s)
		addB("Ldx"+s.name, "OpLdx"+s.name, "dst, src Register, off int16", "Dst: dst, Src: src, Off: off",
			fmt.Sprintf(`the load "rD = *(u%s *)(rS + off)" ([OpLdx%s]).`, s.bits, s.name), "ebpf.R3, ebpf.R10, -8", a)
	}
	for _, s := range sizes[:3] {
		addB("Ldxs"+s.name, "OpLdxs"+s.name, "dst, src Register, off int16", "Dst: dst, Src: src, Off: off",
			fmt.Sprintf(`the sign-extending load "rD = *(s%s *)(rS + off)" ([OpLdxs%s]).`, s.bits, s.name),
			"ebpf.R3, ebpf.R7, 12", fmt.Sprintf("r3 = *(s%s *)(r7 + 12)", s.bits))
	}
	for _, s := range sizes {
		addB("St"+s.name, "OpSt"+s.name, "dst Register, off int16, imm int32", "Dst: dst, Off: off, Imm: imm",
			fmt.Sprintf(`the store "*(u%s *)(rD + off) = imm" ([OpSt%s]).`, s.bits, s.name),
			"ebpf.R3, 12, -7", fmt.Sprintf("*(u%s *)(r3 + 12) = -7", s.bits))
	}
	for _, s := range sizes {
		addB("Stx"+s.name, "OpStx"+s.name, "dst, src Register, off int16", "Dst: dst, Src: src, Off: off",
			fmt.Sprintf(`the store "*(u%s *)(rD + off) = rS" ([OpStx%s]).`, s.bits, s.name),
			"ebpf.R10, ebpf.R7, -8", stxAsm(s))
	}
	for _, s := range sizes[2:] {
		rg := "r"
		if s.name == "W" {
			rg = "w"
		}
		m := fmt.Sprintf("(u%s *)(r3 + 8)", s.bits)
		for _, a := range []struct{ n, c, sym, name string }{
			{"Add", "AtomicAdd", "+=", "add"}, {"Or", "AtomicOr", "|=", "or"}, {"And", "AtomicAnd", "&=", "and"}, {"Xor", "AtomicXor", "^=", "xor"},
		} {
			addB("Atomic"+a.n+s.bits, "OpAtomic"+s.name, "dst, src Register, off int16", "Dst: dst, Src: src, Off: off, Imm: int32("+a.c+")",
				fmt.Sprintf(`the atomic "lock *(u%s *)(rD + off) %s rS" ([OpAtomic%s] with [%s]).`, s.bits, a.sym, s.name, a.c),
				"ebpf.R3, ebpf.R7, 8", fmt.Sprintf("lock *%s %s %s7", m, a.sym, rg))
			addB("AtomicFetch"+a.n+s.bits, "OpAtomic"+s.name, "dst, src Register, off int16", "Dst: dst, Src: src, Off: off, Imm: int32("+a.c+" | AtomicFetch)",
				fmt.Sprintf(`the atomic fetch-and-%s: rS receives the old value ([OpAtomic%s] with [%s] | [AtomicFetch]).`, a.name, s.name, a.c),
				"ebpf.R3, ebpf.R7, 8", fmt.Sprintf("%s7 = atomic_fetch_%s(%s, %s7)", rg, a.name, m, rg))
		}
		xc, cc := "xchg_64", "cmpxchg_64"
		if s.name == "W" {
			xc, cc = "xchg32_32", "cmpxchg32_32"
		}
		addB("AtomicXchg"+s.bits, "OpAtomic"+s.name, "dst, src Register, off int16", "Dst: dst, Src: src, Off: off, Imm: int32(AtomicXchg)",
			fmt.Sprintf(`the atomic exchange of rS with the memory at rD + off ([OpAtomic%s] with [AtomicXchg]).`, s.name),
			"ebpf.R3, ebpf.R7, 8", fmt.Sprintf("%s7 = %s(r3 + 8, %s7)", rg, xc, rg))
		addB("AtomicCmpXchg"+s.bits, "OpAtomic"+s.name, "dst, src Register, off int16", "Dst: dst, Src: src, Off: off, Imm: int32(AtomicCmpXchg)",
			fmt.Sprintf(`the atomic compare-and-exchange of r0 with the memory at rD + off, storing rS on a match ([OpAtomic%s] with [AtomicCmpXchg]).`, s.name),
			"ebpf.R3, ebpf.R7, 8", fmt.Sprintf("%s0 = %s(r3 + 8, %s0, %s7)", rg, cc, rg, rg))
	}
	for _, s := range sizes {
		rg := "r"
		if s.name != "DW" {
			rg = "w"
		}
		addB("AtomicLoadAcq"+s.bits, "OpAtomic"+s.name, "dst, src Register, off int16", "Dst: dst, Src: src, Off: off, Imm: int32(AtomicLoadAcq)",
			fmt.Sprintf(`the load-acquire "rD = load_acquire((u%s *)(rS + off))" ([OpAtomic%s] with [AtomicLoadAcq]); the value is zero-extended.`, s.bits, s.name),
			"ebpf.R3, ebpf.R7, 8", fmt.Sprintf("%s3 = load_acquire((u%s *)(r7 + 8))", rg, s.bits))
		addB("AtomicStoreRel"+s.bits, "OpAtomic"+s.name, "dst, src Register, off int16", "Dst: dst, Src: src, Off: off, Imm: int32(AtomicStoreRel)",
			fmt.Sprintf(`the store-release "store_release((u%s *)(rD + off), rS)" ([OpAtomic%s] with [AtomicStoreRel]).`, s.bits, s.name),
			"ebpf.R3, ebpf.R7, 8", fmt.Sprintf("store_release((u%s *)(r3 + 8), %s7)", s.bits, rg))
	}
	for _, s := range sizes[:3] {
		addB("LdAbs"+s.name, "OpLdAbs"+s.name, "imm int32", "Imm: imm",
			fmt.Sprintf(`the legacy packet load "r0 = *(u%s *)skb[imm]" ([OpLdAbs%s]).`, s.bits, s.name), "12", fmt.Sprintf("r0 = *(u%s *)skb[12]", s.bits))
		addB("LdInd"+s.name, "OpLdInd"+s.name, "src Register, imm int32", "Src: src, Imm: imm",
			fmt.Sprintf(`the legacy packet load "r0 = *(u%s *)skb[rS + imm]" ([OpLdInd%s]). LLVM can only express imm 0.`, s.bits, s.name),
			"ebpf.R7, 0", fmt.Sprintf("r0 = *(u%s *)skb[r7]", s.bits))
	}

	for _, s := range sizes {
		mem = append(mem, entry{"OpLdx" + s.name, comp("ClassLDX", "ModeMEM", s.konst),
			fmt.Sprintf(`"rD = *(u%s *)(rS + off)".`, s.bits), ldxA(s)})
	}
	for _, s := range sizes[:3] {
		mem = append(mem, entry{"OpLdxs" + s.name, comp("ClassLDX", "ModeMEMSX", s.konst),
			fmt.Sprintf(`"rD = *(s%s *)(rS + off)", a sign-extending load.`, s.bits),
			fmt.Sprintf("r1 = *(s%s *)(r2 + 0)", s.bits)})
	}
	for _, s := range sizes {
		mem = append(mem, entry{"OpSt" + s.name, comp("ClassST", "ModeMEM", s.konst),
			fmt.Sprintf(`"*(u%s *)(rD + off) = imm", a store of an immediate.`, s.bits),
			fmt.Sprintf("*(u%s *)(r1 + 0) = 5", s.bits)})
	}
	for _, s := range sizes {
		mem = append(mem, entry{"OpStx" + s.name, comp("ClassSTX", "ModeMEM", s.konst),
			fmt.Sprintf(`"*(u%s *)(rD + off) = rS", a store of a register.`, s.bits), stxA(s)})
	}
	for _, s := range sizes[:2] {
		mem = append(mem, entry{"OpAtomic" + s.name, comp("ClassSTX", "ModeATOMIC", s.konst),
			fmt.Sprintf(`"w1 = load_acquire((u%s *)(rS + off))" and "store_release((u%s *)(rD + off), rS)". `+
				"Only the [AtomicLoadAcq] and [AtomicStoreRel] operations in Imm exist at this size.", s.bits, s.bits),
			fmt.Sprintf("w1 = load_acquire((u%s *)(r2 + 0))", s.bits)})
	}
	for _, s := range sizes[2:] {
		mem = append(mem, entry{"OpAtomic" + s.name, comp("ClassSTX", "ModeATOMIC", s.konst),
			fmt.Sprintf(`"lock *(u%s *)(rD + off) += rS" and the other atomic read-modify-write forms, and the load-acquire and store-release. `+
				"The operation is the [AtomicOp] in Imm.", s.bits), atomicAsm(s)})
	}
	for _, s := range sizes[:3] {
		mem = append(mem, entry{"OpLdAbs" + s.name, comp("ClassLD", "ModeABS", s.konst),
			fmt.Sprintf(`"r0 = *(u%s *)skb[imm]", the legacy absolute packet load.`, s.bits),
			fmt.Sprintf("r0 = *(u%s *)skb[5]", s.bits)})
	}
	for _, s := range sizes[:3] {
		mem = append(mem, entry{"OpLdInd" + s.name, comp("ClassLD", "ModeIND", s.konst),
			fmt.Sprintf(`"r0 = *(u%s *)skb[rS + imm]", the legacy indirect packet load.`, s.bits),
			fmt.Sprintf("r0 = *(u%s *)skb[r2]", s.bits)})
	}

	// Existing constants, defined in opcode.go; listed so the tests check
	// them against LLVM as well.
	existing := []entry{
		{"OpLdImm64", "", "", "r1 = 5 ll"},
		{"OpJA", "", "", "goto +1"},
		{"OpGotol", "", "", "gotol +1"},
		{"OpCall", "", "", "call 1"},
		{"OpExit", "", "", "exit"},
	}
	return []group{
		{"ALU", alu}, {"Byte order", endian}, {"Jump", jmp}, {"Memory", mem}, {"Existing", existing},
	}
}

func ldxAsm(s size) (string, string) {
	if s.name == "DW" {
		return "r1 = *(u64 *)(r2 + 0)", "r3 = *(u64 *)(r10 - 8)"
	}
	return fmt.Sprintf("w1 = *(u%s *)(r2 + 0)", s.bits), fmt.Sprintf("w3 = *(u%s *)(r10 - 8)", s.bits)
}

func ldxA(s size) string { a, _ := ldxAsm(s); return a }

func stxAsm(s size) string {
	if s.name == "DW" {
		return "*(u64 *)(r10 - 8) = r7"
	}
	return fmt.Sprintf("*(u%s *)(r10 - 8) = w7", s.bits)
}

func stxA(s size) string {
	if s.name == "DW" {
		return "*(u64 *)(r1 + 0) = r2"
	}
	return fmt.Sprintf("*(u%s *)(r1 + 0) = w2", s.bits)
}

func atomicAsm(s size) string {
	if s.name == "DW" {
		return "lock *(u64 *)(r1 + 0) += r2"
	}
	return "lock *(u32 *)(r1 + 0) += w2"
}

func main() {
	log.SetFlags(0)
	log.SetPrefix("mkopcodes: ")
	groups := build()

	var code, test, mn bytes.Buffer
	code.WriteString("// Code generated by mkopcodes; DO NOT EDIT.\n\npackage ebpf\n\n")
	test.WriteString("// Code generated by mkopcodes; DO NOT EDIT.\n\npackage ebpf_test\n\nimport \"github.com/tehmaze/bpf/ebpf\"\n\n")
	test.WriteString("// generatedOpcodes lists every constant of zopcodes.go, then the older\n// complete opcodes, with the LLVM assembler line that the tests use.\n")
	test.WriteString("var generatedOpcodes = []struct {\n\tName string\n\tOp   ebpf.Opcode\n\tAsm  string\n\tNew  bool\n}{\n")

	seen := map[string]bool{}
	for _, g := range groups {
		if g.title != "Existing" {
			fmt.Fprintf(&code, "// %s opcodes.\nconst (\n", g.title)
		}
		for i, e := range g.entries {
			if seen[e.name] {
				log.Fatalf("duplicate %s", e.name)
			}
			seen[e.name] = true
			if g.title != "Existing" {
				if i > 0 {
					code.WriteString("\n")
				}
				fmt.Fprintf(&code, "\t// %s is %s\n\t%s Opcode = %s\n", e.name, e.doc, e.name, e.expr)
			}
			fmt.Fprintf(&test, "\t{%q, ebpf.%s, %q, %t},\n", e.name, e.name, e.asm, g.title != "Existing")
			fmt.Fprintf(&mn, "%s\t%s\n", e.name, e.asm)
		}
		if g.title != "Existing" {
			code.WriteString(")\n\n")
		}
	}
	test.WriteString("}\n\n")

	// Builders.
	var bcode bytes.Buffer
	bcode.WriteString("// Code generated by mkopcodes; DO NOT EDIT.\n\npackage ebpf\n\n")
	test.WriteString("// generatedBuilders lists every builder with an example call. LLVM is false\n// for the forms that llvm-mc cannot assemble.\n")
	test.WriteString("var generatedBuilders = []struct {\n\tName string\n\tIns  ebpf.Instruction\n\tAsm  string\n\tLLVM bool\n}{\n")
	var bn bytes.Buffer
	for _, b := range blds {
		if seen[b.name] {
			log.Fatalf("duplicate %s", b.name)
		}
		seen[b.name] = true
		fmt.Fprintf(&bcode, "// %s returns %s\nfunc %s(%s) Instruction {\n\treturn Instruction{Op: %s", b.name, b.doc, b.name, b.params, b.op)
		if b.body != "" {
			bcode.WriteString(", " + b.body)
		}
		bcode.WriteString("}\n}\n\n")
		fmt.Fprintf(&test, "\t{%q, ebpf.%s(%s), %q, %t},\n", b.name, b.name, b.args, b.asm, !b.noLLVM)
		if !b.noLLVM {
			fmt.Fprintf(&bn, "%s\t%s\n", b.name, b.asm)
		}
	}
	test.WriteString("}\n")
	write("zbuilders.go", gofmt(bcode.Bytes()))
	write("testdata/opcodes/builders.txt", bn.Bytes())

	write("zopcodes.go", gofmt(code.Bytes()))
	write("zopcodes_test.go", gofmt(test.Bytes()))
	write("testdata/opcodes/mnemonics.txt", mn.Bytes())

	for _, g := range groups {
		fmt.Printf("%-10s %d\n", g.title, len(g.entries))
	}
}

func gofmt(b []byte) []byte {
	out, err := format.Source(b)
	if err != nil {
		log.Fatalf("gofmt: %v\n%s", err, b)
	}
	return out
}

func write(path string, b []byte) {
	if err := os.WriteFile(path, b, 0o644); err != nil {
		log.Fatal(err)
	}
}
