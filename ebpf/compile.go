package ebpf

import (
	"fmt"
	"math"

	"github.com/tehmaze/bpf"
)

// opPlaceholder marks the second slot of an LD_IMM64. It is not a valid
// opcode and is never executed: jumps may not target it and LD_IMM64 skips it.
const opPlaceholder = 0xff

// op is one slot of the flattened program, in the form the interpreter runs.
type op struct {
	// imm64 is the sign-extended immediate, or the LD_IMM64 value.
	imm64 uint64
	// target is the absolute slot of a jump, gotol or bpf-to-bpf call.
	target int32
	// imm is the raw immediate (atomic operation, END width).
	imm int32
	off int16
	// code is the opcode byte.
	code     uint8
	dst, src uint8
}

func insnError(pc int, sentinel error, format string, args ...any) error {
	return &bpf.InstructionError{PC: pc, Err: fmt.Errorf("%w: "+format, append([]any{sentinel}, args...)...)}
}

// compile flattens a program into slot-indexed ops and performs the
// structural checks that make interpretation memory safe. It is the part of
// New that a full verifier would extend.
func compile(insns []Instruction) ([]op, error) {
	n := 0
	for _, ins := range insns {
		n += ins.Slots()
		if n > math.MaxInt32 {
			return nil, fmt.Errorf("%w: program too long", bpf.ErrInvalidProgram)
		}
	}
	if n == 0 {
		return nil, fmt.Errorf("%w: empty program", bpf.ErrInvalidProgram)
	}
	ops := make([]op, n)
	pc := 0
	last := 0
	for _, ins := range insns {
		o, err := checkInsn(pc, ins)
		if err != nil {
			return nil, err
		}
		ops[pc] = o
		last = pc
		if ins.Slots() == 2 {
			ops[pc+1].code = opPlaceholder
		}
		pc += ins.Slots()
	}
	// Control flow: resolve targets and make sure execution cannot fall off
	// the end.
	for pc := 0; pc < n; pc++ {
		o := &ops[pc]
		if o.code == opPlaceholder {
			continue
		}
		var rel int64
		switch {
		case o.code == uint8(OpJA):
			rel = int64(o.off)
		case o.code == uint8(OpGotol):
			rel = int64(o.imm)
		case o.code == uint8(OpCall):
			rel = int64(o.imm)
		case Opcode(o.code).IsJump() && Opcode(o.code) != OpExit:
			rel = int64(o.off)
		default:
			continue
		}
		t := int64(pc) + 1 + rel
		if t < 0 || t >= int64(n) {
			return nil, insnError(pc, bpf.ErrInvalidProgram, "jump target %d out of range", t)
		}
		if ops[t].code == opPlaceholder {
			return nil, insnError(pc, bpf.ErrInvalidProgram, "jump target %d is inside LD_IMM64", t)
		}
		o.target = int32(t)
	}
	switch Opcode(ops[last].code) {
	case OpExit, OpJA, OpGotol:
	default:
		return nil, insnError(last, bpf.ErrInvalidProgram, "program does not end in exit or unconditional jump")
	}
	return ops, nil
}

func validAtomic(imm int32) bool {
	switch AtomicOp(imm) {
	case AtomicAdd, AtomicAdd | AtomicFetch,
		AtomicOr, AtomicOr | AtomicFetch,
		AtomicAnd, AtomicAnd | AtomicFetch,
		AtomicXor, AtomicXor | AtomicFetch,
		AtomicXchg, AtomicCmpXchg:
		return true
	}
	return false
}

// checkInsn validates one instruction and converts it to an op. Jump targets
// are resolved by the caller.
func checkInsn(pc int, ins Instruction) (op, error) {
	bad := func(format string, args ...any) (op, error) {
		return op{}, insnError(pc, bpf.ErrInvalidInstruction, format, args...)
	}
	if ins.Dst > 10 || ins.Src > 10 {
		return bad("register out of range (dst=%d src=%d)", ins.Dst, ins.Src)
	}
	code := ins.Op
	o := op{
		imm64: uint64(int64(ins.Imm)),
		imm:   ins.Imm,
		off:   ins.Off,
		code:  uint8(code),
		dst:   uint8(ins.Dst),
		src:   uint8(ins.Src),
	}
	switch code.Class() {
	case ClassLD:
		switch {
		case code == OpLdImm64:
			if ins.Src != 0 {
				return bad("LD_IMM64 pseudo source %d not supported", ins.Src)
			}
			if ins.Dst == R10 {
				return bad("write to r10")
			}
			o.imm64 = ins.Imm64
		case (code.Mode() == ModeABS || code.Mode() == ModeIND) && code.Size() != SizeDW:
			// Legacy packet access: result in r0, index register is src.
		default:
			return bad("unsupported LD opcode %#02x", uint8(code))
		}
	case ClassLDX:
		if ins.Dst == R10 {
			return bad("write to r10")
		}
		switch {
		case code.Mode() == ModeMEM:
		case code.Mode() == ModeMEMSX && code.Size() != SizeDW:
		default:
			return bad("unsupported LDX opcode %#02x", uint8(code))
		}
	case ClassST:
		if code.Mode() != ModeMEM {
			return bad("unsupported ST opcode %#02x", uint8(code))
		}
	case ClassSTX:
		switch code.Mode() {
		case ModeMEM:
		case ModeATOMIC:
			if code.Size() != SizeW && code.Size() != SizeDW {
				return bad("atomic of size %d", code.Size().Bytes())
			}
			if !validAtomic(ins.Imm) {
				return bad("unknown atomic operation %#x", ins.Imm)
			}
			if ins.Imm&int32(AtomicFetch) != 0 && AtomicOp(ins.Imm) != AtomicCmpXchg && ins.Src == R10 {
				return bad("write to r10")
			}
		default:
			return bad("unsupported STX opcode %#02x", uint8(code))
		}
	case ClassALU, ClassALU64:
		if err := checkALU(ins, code); err != "" {
			return bad("%s", err)
		}
	case ClassJMP, ClassJMP32:
		if err := checkJump(ins, code); err != "" {
			return bad("%s", err)
		}
		if err := checkCall(pc, ins, code); err != nil {
			return op{}, err
		}
	}
	return o, nil
}

func checkALU(ins Instruction, code Opcode) string {
	if ins.Dst == R10 {
		return "write to r10"
	}
	is64 := code.Class() == ClassALU64
	switch code.ALUOp() {
	case ALUAdd, ALUSub, ALUMul, ALUOr, ALUAnd, ALULsh, ALURsh, ALUXor, ALUArsh:
		if ins.Off != 0 {
			return "non-zero offset"
		}
	case ALUDiv, ALUMod:
		if ins.Off != 0 && ins.Off != 1 {
			return "offset must be 0 or 1"
		}
	case ALUNeg:
		if ins.Off != 0 || code.Source() != SourceK {
			return "bad NEG encoding"
		}
	case ALUMov:
		switch ins.Off {
		case 0:
		case 8, 16:
			if code.Source() != SourceX {
				return "sign-extending move needs a register source"
			}
		case 32:
			if !is64 || code.Source() != SourceX {
				return "invalid sign-extending move"
			}
		default:
			return "invalid MOV offset"
		}
	case ALUEnd:
		if ins.Off != 0 || (ins.Imm != 16 && ins.Imm != 32 && ins.Imm != 64) {
			return "invalid byte swap width"
		}
		if is64 && code.Source() != SourceK {
			return "bswap needs the immediate source bit"
		}
	default:
		return fmt.Sprintf("unknown ALU operation %#02x", uint8(code))
	}
	return ""
}

func checkJump(ins Instruction, code Opcode) string {
	switch code.JumpOp() {
	case JumpA:
		if code.Source() != SourceK {
			return "invalid JA encoding"
		}
	case JumpEQ, JumpGT, JumpGE, JumpSET, JumpNE, JumpSGT, JumpSGE, JumpLT, JumpLE, JumpSLT, JumpSLE:
	case JumpCALL, JumpEXIT:
		if code.Class() != ClassJMP || code.Source() != SourceK {
			return "invalid call or exit encoding"
		}
	default:
		return fmt.Sprintf("unknown jump operation %#02x", uint8(code))
	}
	return ""
}

// checkCall validates a CALL instruction. It is the hook where a later
// phase resolves helper IDs against a helper set.
func checkCall(pc int, ins Instruction, code Opcode) error {
	if code != OpCall {
		return nil
	}
	switch ins.Src {
	case CallPseudo:
		return nil
	case CallHelper:
		return insnError(pc, bpf.ErrUnknownHelper, "helper %d", ins.Imm)
	default:
		return insnError(pc, bpf.ErrInvalidInstruction, "kfunc and unknown call kinds are not supported")
	}
}
