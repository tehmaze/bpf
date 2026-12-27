//go:build linux

package loadcheck

import (
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestOracleReservedFields loads instructions with a value in a field that the
// instruction does not use, on a path that runs and on one that never does.
func TestOracleReservedFields(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	with := func(in ebpf.Instruction, set func(*ebpf.Instruction)) ebpf.Instruction {
		set(&in)
		return in
	}
	dst := func(in *ebpf.Instruction) { in.Dst = 1 }
	src := func(n ebpf.Register) func(*ebpf.Instruction) { return func(in *ebpf.Instruction) { in.Src = n } }
	off := func(n int16) func(*ebpf.Instruction) { return func(in *ebpf.Instruction) { in.Off = n } }
	imm := func(in *ebpf.Instruction) { in.Imm = 1 }
	op := func(o ebpf.Opcode) func(*ebpf.Instruction) { return func(in *ebpf.Instruction) { in.Op = o } }

	const (
		fromReg = ebpf.Opcode(ebpf.SourceX)
		neg     = ebpf.Opcode(ebpf.ClassALU64) | ebpf.Opcode(ebpf.ALUNeg)
		swap    = ebpf.Opcode(ebpf.ClassALU) | ebpf.Opcode(ebpf.ALUEnd)
		exit32  = ebpf.Opcode(ebpf.ClassJMP32) | ebpf.Opcode(ebpf.JumpEXIT)
		call32  = ebpf.Opcode(ebpf.ClassJMP32) | ebpf.Opcode(ebpf.JumpCALL)
	)
	// The mainline tables date gotol to Linux 6.6, but 6.1.y has it since a
	// backport.
	gotolBackport := k == bpf.KernelVersion{Major: 6, Minor: 1}
	random := ebpf.CallImm(ebpf.HelperGetPrandomU32)
	negate := ebpf.Instruction{Op: neg, Dst: cR8}
	bswap := ebpf.Instruction{Op: swap, Dst: cR8, Imm: 16}
	gotol := ebpf.Instruction{Op: ebpf.OpGotol}
	mayGoto := ebpf.Instruction{Op: ebpf.OpMayGoto}
	abs := ebpf.Instruction{Op: ebpf.Opcode(ebpf.ClassLD) | ebpf.Opcode(ebpf.ModeABS)}
	ind := ebpf.Instruction{Op: ebpf.Opcode(ebpf.ClassLD) | ebpf.Opcode(ebpf.ModeIND), Src: cR8}

	for _, c := range []struct {
		name string
		in   ebpf.Instruction

		// stricter marks the forms that the verifier may refuse where the
		// kernel takes them.
		stricter bool
	}{
		{"exit", ebpf.Exit(), false},
		{"exit, dst", with(ebpf.Exit(), dst), false},
		{"exit, src 1", with(ebpf.Exit(), src(1)), false},
		{"exit, src 2", with(ebpf.Exit(), src(2)), false},
		{"exit, off", with(ebpf.Exit(), off(1)), false},
		{"exit, imm", with(ebpf.Exit(), imm), false},
		{"exit, from a register", with(ebpf.Exit(), op(ebpf.OpExit|fromReg)), false},
		{"exit, 32-bit", with(ebpf.Exit(), op(exit32)), false},

		{"goto, dst", with(ebpf.JA(0), dst), false},
		{"goto, src", with(ebpf.JA(0), src(1)), false},
		{"goto, imm", with(ebpf.JA(0), imm), false},
		{"gotol", gotol, gotolBackport},
		{"gotol, dst", with(gotol, dst), gotolBackport},
		{"gotol, src", with(gotol, src(1)), gotolBackport},
		{"gotol, off", with(gotol, off(1)), gotolBackport},
		{"may_goto", mayGoto, false},
		{"may_goto, dst", with(mayGoto, dst), false},
		{"may_goto, src 1", with(mayGoto, src(1)), false},
		{"may_goto, src 2", with(mayGoto, src(2)), false},
		{"may_goto, imm", with(mayGoto, imm), false},

		{"call, dst", with(random, dst), false},
		{"call, off", with(random, off(1)), false},
		{"call, src 3", with(random, src(3)), true},
		{"call, 32-bit", with(random, op(call32)), false},
		{"call, from a register", with(random, op(ebpf.OpCall|fromReg)), false},

		{"jump if equal to a number, src", with(ebpf.JeqImm(cR8, 1, 0), src(1)), false},
		{"jump if equal to a register, imm", with(ebpf.JeqReg(cR8, cR8, 0), imm), false},
		{"jump if bits are set, src", with(ebpf.JsetImm(cR8, 1, 0), src(1)), false},
		{"jump if a word is below a number, src", with(ebpf.Jlt32Imm(cR8, 1, 0), src(1)), false},
		{"jump if a word is below a register, imm", with(ebpf.Jlt32Reg(cR8, cR8, 0), imm), false},

		{"add a number, src", with(ebpf.Add64Imm(cR8, 1), src(1)), false},
		{"add a number, off", with(ebpf.Add64Imm(cR8, 1), off(1)), false},
		{"add a register, imm", with(ebpf.Add64Reg(cR8, cR8), imm), false},
		{"divide by a number, src", with(ebpf.Div64Imm(cR8, 3), src(1)), false},
		{"move a number, src", with(ebpf.Mov64Imm(cR8, 1), src(1)), false},
		{"move a number, off", with(ebpf.Mov64Imm(cR8, 1), off(8)), false},
		{"move a register, imm", with(ebpf.Mov64Reg(cR8, cR8), imm), false},
		{"move a word, imm", with(ebpf.Mov32Reg(cR8, cR8), imm), false},
		{"negate", negate, false},
		{"negate, src", with(negate, src(1)), false},
		{"negate, imm", with(negate, imm), false},
		{"swap bytes", bswap, false},
		{"swap bytes, src", with(bswap, src(1)), false},
		{"swap bytes, off", with(bswap, off(1)), false},

		{"swap bytes always", ebpf.Bswap(cR8, 16), false},

		{"signed load", ebpf.LdxsB(cR8, cR10, -8), false},
		{"load, imm", with(ebpf.LdxDW(cR8, cR10, -8), imm), false},
		{"store a register, imm", with(ebpf.StxDW(cR10, cR8, -8), imm), false},
		{"store a number, src", with(ebpf.StDW(cR10, -8, 1), src(1)), false},
		{"load a number, off", with(ebpf.LdImm64(cR8, 1), off(1)), false},
		{"packet load", abs, false},
		{"packet load, dst", with(abs, dst), false},
		{"packet load, src", with(abs, src(1)), false},
		{"packet load, off", with(abs, off(1)), false},
		{"indexed packet load", ind, false},
		{"indexed packet load, dst", with(ind, dst), false},
		{"indexed packet load, off", with(ind, off(1)), false},
	} {
		// R1 is a number, so that a source register of 1 is readable.
		start := kpList{ebpf.Mov64Reg(cR6, cR1), random, ebpf.Mov64Reg(cR8, cR0), ebpf.StDW(cR10, -8, 0), ebpf.Mov64Imm(cR1, 1), ebpf.Mov64Imm(cR0, 0)}
		end := kpList{ebpf.Mov64Imm(cR0, 0), ebpf.Exit()}
		slots := int16(c.in.Slots()) //nolint:gosec // 1 or 2
		live := kpCat(start, kpList{ebpf.JeqImm(cR8, 7, slots), c.in}, end)
		dead := kpCat(start, kpList{ebpf.JeqImm(cR1, 1, slots), c.in}, end)
		traceProbe{name: "reserved; " + c.name, typ: progs.TypeSchedCLS, insns: live, stricter: c.stricter}.check(t, k, rel, nil)
		traceProbe{name: "reserved; " + c.name + "; never runs", typ: progs.TypeSchedCLS, insns: dead, stricter: c.stricter}.check(t, k, rel, nil)
	}

	// A bpf-to-bpf call needs a function to call, after the end of the
	// program.
	local := ebpf.CallRel(2)
	for _, c := range []struct {
		name string
		in   ebpf.Instruction
	}{
		{"local call", local},
		{"local call, dst", with(local, dst)},
		{"local call, off", with(local, off(1))},
	} {
		start := kpList{random, ebpf.Mov64Reg(cR8, cR0), ebpf.Mov64Imm(cR1, 1), ebpf.Mov64Imm(cR0, 0)}
		end := kpList{ebpf.Mov64Imm(cR0, 0), ebpf.Exit(), ebpf.Mov64Imm(cR0, 0), ebpf.Exit()}
		live := kpCat(start, kpList{ebpf.JeqImm(cR8, 7, 1), c.in}, end)
		dead := kpCat(start, kpList{ebpf.JeqImm(cR1, 1, 1), c.in}, end)
		traceProbe{name: "reserved; " + c.name, typ: progs.TypeSchedCLS, insns: live}.check(t, k, rel, nil)
		traceProbe{name: "reserved; " + c.name + "; never runs", typ: progs.TypeSchedCLS, insns: dead}.check(t, k, rel, nil)
	}
}
