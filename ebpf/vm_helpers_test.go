package ebpf

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
)

// Instruction constructors for tests.

func alu64K(op ALUOp, dst Register, imm int32) Instruction {
	return Instruction{Op: Opcode(ClassALU64) | Opcode(op) | Opcode(SourceK), Dst: dst, Imm: imm}
}

func alu64X(op ALUOp, dst, src Register) Instruction {
	return Instruction{Op: Opcode(ClassALU64) | Opcode(op) | Opcode(SourceX), Dst: dst, Src: src}
}

func alu32K(op ALUOp, dst Register, imm int32) Instruction {
	return Instruction{Op: Opcode(ClassALU) | Opcode(op) | Opcode(SourceK), Dst: dst, Imm: imm}
}

func alu32X(op ALUOp, dst, src Register) Instruction {
	return Instruction{Op: Opcode(ClassALU) | Opcode(op) | Opcode(SourceX), Dst: dst, Src: src}
}

func withOff(i Instruction, off int16) Instruction { i.Off = off; return i }

func movK(dst Register, imm int32) Instruction { return alu64K(ALUMov, dst, imm) }
func movX(dst, src Register) Instruction       { return alu64X(ALUMov, dst, src) }

func ld64(dst Register, v uint64) Instruction {
	return Instruction{Op: OpLdImm64, Dst: dst, Imm: int32(uint32(v)), Imm64: v}
}

func ldx(sz Size, dst, src Register, off int16) Instruction {
	return Instruction{Op: Opcode(ClassLDX) | Opcode(ModeMEM) | Opcode(sz), Dst: dst, Src: src, Off: off}
}

func ldxsx(sz Size, dst, src Register, off int16) Instruction {
	return Instruction{Op: Opcode(ClassLDX) | Opcode(ModeMEMSX) | Opcode(sz), Dst: dst, Src: src, Off: off}
}

func stx(sz Size, dst, src Register, off int16) Instruction {
	return Instruction{Op: Opcode(ClassSTX) | Opcode(ModeMEM) | Opcode(sz), Dst: dst, Src: src, Off: off}
}

func st(sz Size, dst Register, off int16, imm int32) Instruction {
	return Instruction{Op: Opcode(ClassST) | Opcode(ModeMEM) | Opcode(sz), Dst: dst, Off: off, Imm: imm}
}

func atomicOp(sz Size, op AtomicOp, dst, src Register, off int16) Instruction {
	return Instruction{Op: Opcode(ClassSTX) | Opcode(ModeATOMIC) | Opcode(sz), Dst: dst, Src: src, Off: off, Imm: int32(op)}
}

func ldAbs(sz Size, imm int32) Instruction {
	return Instruction{Op: Opcode(ClassLD) | Opcode(ModeABS) | Opcode(sz), Imm: imm}
}

func ldInd(sz Size, src Register, imm int32) Instruction {
	return Instruction{Op: Opcode(ClassLD) | Opcode(ModeIND) | Opcode(sz), Src: src, Imm: imm}
}

func jmpK(op JumpOp, dst Register, imm int32, off int16) Instruction {
	return Instruction{Op: Opcode(ClassJMP) | Opcode(op) | Opcode(SourceK), Dst: dst, Imm: imm, Off: off}
}

func jmpX(op JumpOp, dst, src Register, off int16) Instruction {
	return Instruction{Op: Opcode(ClassJMP) | Opcode(op) | Opcode(SourceX), Dst: dst, Src: src, Off: off}
}

func jmp32K(op JumpOp, dst Register, imm int32, off int16) Instruction {
	return Instruction{Op: Opcode(ClassJMP32) | Opcode(op) | Opcode(SourceK), Dst: dst, Imm: imm, Off: off}
}

func jmp32X(op JumpOp, dst, src Register, off int16) Instruction {
	return Instruction{Op: Opcode(ClassJMP32) | Opcode(op) | Opcode(SourceX), Dst: dst, Src: src, Off: off}
}

// ldFunc is the LD_IMM64 that loads the address of the function rel slots after
// the next instruction.
func ldFunc(dst Register, rel int32) Instruction { return LdFunc(dst, rel) }

func ja(off int16) Instruction    { return Instruction{Op: OpJA, Off: off} }
func gotol(imm int32) Instruction { return Instruction{Op: OpGotol, Imm: imm} }
func call(rel int32) Instruction  { return Instruction{Op: OpCall, Src: CallPseudo, Imm: rel} }
func exit() Instruction           { return Instruction{Op: OpExit} }

func endian(class Class, src Source, dst Register, width int32) Instruction {
	return Instruction{Op: Opcode(class) | Opcode(ALUEnd) | Opcode(src), Dst: dst, Imm: width}
}

// prog concatenates instruction groups.
func prog(parts ...any) []Instruction {
	var out []Instruction
	for _, p := range parts {
		switch v := p.(type) {
		case Instruction:
			out = append(out, v)
		case []Instruction:
			out = append(out, v...)
		default:
			panic("prog: bad part")
		}
	}
	return out
}

// run builds and runs a program.
func run(t testing.TB, insns []Instruction, mem []byte, opts ...Option) (uint64, error) {
	t.Helper()
	vm, err := New(insns, opts...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return vm.Run(mem)
}

// wantErrAt checks that err wraps sentinel at the given pc.
func wantErrAt(t testing.TB, err, sentinel error, pc int) {
	t.Helper()
	var ie *bpf.InstructionError
	if !errors.As(err, &ie) {
		t.Fatalf("error %v is not an *InstructionError", err)
	}
	if !errors.Is(err, sentinel) {
		t.Fatalf("error %v does not wrap %v", err, sentinel)
	}
	if ie.PC != pc {
		t.Fatalf("error pc = %d, want %d (%v)", ie.PC, pc, err)
	}
}
