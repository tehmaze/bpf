package verifier

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestReservedFields holds instructions with a value in a field they do not
// use to what the kernels said of them in TestOracleReservedFields.
func TestReservedFields(t *testing.T) {
	const (
		exit = "BPF_EXIT uses reserved fields"
		open = "a malformed instruction sits in code that no path reaches"
	)
	set := func(in ebpf.Instruction, f func(*ebpf.Instruction)) ebpf.Instruction {
		f(&in)
		return in
	}
	src := func(in *ebpf.Instruction) { in.Src = 1 }
	dst := func(in *ebpf.Instruction) { in.Dst = 1 }
	imm := func(in *ebpf.Instruction) { in.Imm = 1 }
	off := func(in *ebpf.Instruction) { in.Off = 1 }
	random := ebpf.CallImm(ebpf.HelperGetPrandomU32)
	gotol := ebpf.Instruction{Op: ebpf.OpGotol}
	mayGoto := ebpf.Instruction{Op: ebpf.OpMayGoto}
	load, store := ebpf.LdxDW(r8, r10, -8), ebpf.StxDW(r10, r8, -8)

	for _, c := range []struct {
		name   string
		in     ebpf.Instruction
		dead   bool
		kernel string
		want   string
		kind   Kind
	}{
		{"exit", ebpf.Exit(), false, "7.3", "", 0},
		{"exit with an offset", set(ebpf.Exit(), off), false, "7.3", "", 0},
		{"exit with a source", set(ebpf.Exit(), src), false, "", exit, KindStructure},
		{"exit with a source", set(ebpf.Exit(), src), false, "4.19", exit, KindStructure},
		{"exit with a source", set(ebpf.Exit(), src), false, "7.3", exit, KindStructure},
		{"exit with a destination", set(ebpf.Exit(), dst), false, "7.3", exit, KindStructure},
		{"exit with an immediate", set(ebpf.Exit(), imm), false, "7.3", exit, KindStructure},
		{"exit with a source", set(ebpf.Exit(), src), true, "7.0", open, KindOther},
		{"exit with a source", set(ebpf.Exit(), src), true, "7.1", exit, KindStructure},
		{"goto with a source", set(ebpf.JA(0), src), false, "7.0", "BPF_JA uses reserved fields", KindStructure},
		{"goto with an immediate", set(ebpf.JA(0), imm), false, "7.0", "BPF_JA uses reserved fields", KindStructure},
		{"gotol with an offset", set(gotol, off), false, "6.6", "BPF_JA uses reserved fields", KindStructure},
		{"jump with a source", set(ebpf.JeqImm(r8, 1, 0), src), false, "7.0", "BPF_JMP/JMP32 uses reserved fields", KindStructure},
		{"jump with an immediate", set(ebpf.JeqReg(r8, r9, 0), imm), false, "7.0", "BPF_JMP/JMP32 uses reserved fields", KindStructure},
		{"call with a destination", set(random, dst), false, "7.0", "BPF_CALL uses reserved fields", KindStructure},
		{"call with an offset", set(random, off), true, "7.0", open, KindOther},
		{"add with a source", set(ebpf.Add64Imm(r8, 1), src), false, "7.0", "BPF_ALU uses reserved fields", KindStructure},
		{"load with an immediate", set(load, imm), true, "7.0", "BPF_LDX uses reserved fields", KindStructure},
		{"store with an immediate", set(store, imm), true, "5.10", "BPF_STX uses reserved fields", KindStructure},
		{"store with an immediate", set(store, imm), true, "5.15", open, KindOther},

		// The opcode is checked before the walk on every release.
		{"32-bit jump", ebpf.Jlt32Imm(r8, 1, 0), true, "4.19", "requires kernel 5.1", KindUnsupported},
		{"32-bit jump", ebpf.Jlt32Imm(r8, 1, 0), true, "5.4", "", 0},
		{"gotol", gotol, true, "5.15", "requires kernel 6.6", KindUnsupported},
		{"may_goto", mayGoto, true, "6.6", "requires kernel 6.9", KindUnsupported},
		{"signed load", ebpf.LdxsB(r8, r10, -8), true, "6.1", "requires kernel 6.6", KindUnsupported},
		{"swap bytes always", ebpf.Bswap(r8, 16), true, "6.1", "requires kernel 6.6", KindUnsupported},
	} {
		where := " that a path reaches on "
		if c.dead {
			where = " that no path reaches on "
		}
		runUnsound(t, []unsoundCase{{
			name: c.name + where + c.kernel, typ: progs.TypeSchedCLS, kernel: c.kernel, want: c.want, kind: c.kind,
			prog: func(a *ebpf.Assembler) {
				a.Emit(random, ebpf.Mov64Reg(r8, r0), ebpf.Mov64Imm(r9, 1), ebpf.StDW(r10, -8, 0), ebpf.Mov64Imm(r1, 1), ebpf.Mov64Imm(r0, 0))
				if c.dead {
					a.Emit(ebpf.JeqImm(r9, 1, 1), c.in)
				} else {
					a.Emit(ebpf.JeqImm(r8, 7, 1), c.in)
				}
				a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
			},
		}})
	}
}
