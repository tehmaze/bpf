package scalar

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf"
)

// run executes insns in the interpreter and returns R0.
func run(t testing.TB, insns []ebpf.Instruction, mem []byte) uint64 {
	t.Helper()
	vm, err := ebpf.New(insns)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	r, err := vm.Run(mem)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return r
}

func ld(dst ebpf.Register, v uint64) ebpf.Instruction {
	return ebpf.Instruction{Op: ebpf.OpLdImm64, Dst: dst, Imm64: v, Imm: int32(v)}
}

func exit() ebpf.Instruction { return ebpf.Instruction{Op: ebpf.OpExit} }

// concreteALU runs R0 = a; R1 = b; R0 op= R1 in the interpreter.
func concreteALU(t testing.TB, op ebpf.ALUOp, off int16, a, b uint64, is64 bool) uint64 {
	class := ebpf.ClassALU
	if is64 {
		class = ebpf.ClassALU64
	}
	return run(t, []ebpf.Instruction{
		ld(ebpf.R0, a), ld(ebpf.R1, b),
		{Op: ebpf.Opcode(class) | ebpf.Opcode(op) | ebpf.Opcode(ebpf.SourceX), Dst: ebpf.R0, Src: ebpf.R1, Off: off},
		exit(),
	}, nil)
}

// concreteBranch reports whether "if R0 op R1" is taken for a and b.
func concreteBranch(t testing.TB, op ebpf.JumpOp, a, b uint64, is32 bool) bool {
	class := ebpf.ClassJMP
	if is32 {
		class = ebpf.ClassJMP32
	}
	return run(t, []ebpf.Instruction{
		ld(ebpf.R0, a), ld(ebpf.R1, b),
		{Op: ebpf.Opcode(class) | ebpf.Opcode(op) | ebpf.Opcode(ebpf.SourceX), Dst: ebpf.R0, Src: ebpf.R1, Off: 2},
		{Op: ebpf.OpMov64Imm, Dst: ebpf.R0, Imm: 0},
		exit(),
		{Op: ebpf.OpMov64Imm, Dst: ebpf.R0, Imm: 1},
		exit(),
	}, nil) == 1
}
