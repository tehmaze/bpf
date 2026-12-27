package fields

// Set is a set of instruction fields.
type Set uint8

// Fields of an instruction.
const (
	Dst Set = 1 << iota
	Src
	Off
	Imm
)

// Parts of an opcode.
const (
	classLD    = 0x00
	classLDX   = 0x01
	classST    = 0x02
	classSTX   = 0x03
	classALU   = 0x04
	classJMP   = 0x05
	classJMP32 = 0x06
	classALU64 = 0x07

	// fromReg is the bit of an operation whose second operand is a register.
	fromReg = 0x08

	modeIMM = 0x00
	modeABS = 0x20
	modeIND = 0x40
	modeMEM = 0x60

	aluDiv = 0x30
	aluNeg = 0x80
	aluMod = 0x90
	aluMov = 0xb0
	aluEnd = 0xd0

	jmpAlways = 0x00
	jmpCall   = 0x80
	jmpExit   = 0x90
	jmpCond   = 0xe0

	// srcKfunc is the source register of a kfunc call, which uses the offset.
	srcKfunc = 2

	// offAddrSpace is the offset of an address space cast, a register move
	// that uses the immediate.
	offAddrSpace = 1
)

// Reserved returns the fields that the kernel requires to be zero in an
// instruction with the given opcode, source register and offset. An opcode that
// no kernel knows has none.
func Reserved(op, src uint8, off int16) Set {
	// operand is the field of the second operand that is not in use.
	operand := Src
	if op&fromReg != 0 {
		operand = Imm
	}
	switch class := op & 0x07; class {
	case classLD:
		switch op & 0xe0 {
		case modeIMM:
			return Off
		case modeABS:
			return Dst | Src | Off
		case modeIND:
			return Dst | Off
		}
	case classLDX:
		return Imm
	case classST:
		return Src
	case classSTX:
		if op&0xe0 == modeMEM {
			return Imm
		}
	case classALU, classALU64:
		switch op & 0xf0 {
		case aluNeg:
			return Src | Off | Imm
		case aluEnd:
			return Src | Off
		case aluDiv, aluMod:
			return operand
		case aluMov:
			if op&fromReg == 0 {
				return Src | Off
			}
			if class == classALU64 && off == offAddrSpace {
				return 0
			}
			return Imm
		}
		return operand | Off
	case classJMP, classJMP32:
		switch op & 0xf0 {
		case jmpAlways:
			switch {
			case op&fromReg != 0:
				return Src | Off | Imm
			case class == classJMP32:
				return Dst | Src | Off
			}
			return Dst | Src | Imm
		case jmpCall:
			switch {
			case op&fromReg != 0:
				return Src | Off | Imm
			case src == srcKfunc:
				return Dst
			}
			return Dst | Off
		case jmpExit:
			return Dst | Src | Imm
		case jmpCond:
			return Dst | Src | Imm
		}
		return operand
	}
	return 0
}

// Used returns the reserved fields of an instruction that are not zero.
func Used(op, dst, src uint8, off int16, imm int32) Set {
	var s Set
	if dst != 0 {
		s |= Dst
	}
	if src != 0 {
		s |= Src
	}
	if off != 0 {
		s |= Off
	}
	if imm != 0 {
		s |= Imm
	}
	return s & Reserved(op, src, off)
}

// Message is what the kernel says of an instruction that uses a reserved field.
func Message(op uint8) string {
	name := ""
	switch class := op & 0x07; class {
	case classLD:
		if name = "BPF_LD_[ABS|IND]"; op&0xe0 == modeIMM {
			name = "BPF_LD_IMM64"
		}
	case classLDX:
		name = "BPF_LDX"
	case classST:
		name = "BPF_ST"
	case classSTX:
		name = "BPF_STX"
	case classALU, classALU64:
		switch op & 0xf0 {
		case aluNeg:
			name = "BPF_NEG"
		case aluEnd:
			name = "BPF_END"
		case aluMov:
			name = "BPF_MOV"
		default:
			name = "BPF_ALU"
		}
	default:
		switch op & 0xf0 {
		case jmpAlways:
			if name = "BPF_JA"; op&fromReg != 0 {
				name = "BPF_JA|BPF_X"
			}
		case jmpCall:
			name = "BPF_CALL"
		case jmpExit:
			name = "BPF_EXIT"
		case jmpCond:
			name = "BPF_JCOND"
		default:
			name = "BPF_JMP/JMP32"
		}
	}
	return name + " uses reserved fields"
}
