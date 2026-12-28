package verifier

import (
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestMovedBelowStart checks accesses through pointers that a constant moved
// below the start of their region. Every access is within the region. Until
// Linux 7.0 the kernel held the constant apart from the variable offset; from
// 7.1 it holds one offset, which must not be negative. The kernels' answers are
// in TestOracleMovedPointers of package loadcheck.
func TestMovedBelowStart(t *testing.T) {
	value := func(move ...ebpf.Instruction) []ebpf.Instruction {
		insns := []ebpf.Instruction{ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.Mov64Reg(r6, r0), ebpf.And64Imm(r6, 3),
			ebpf.StW(r10, -4, 0), ebpf.LdMapFD(r1, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4),
			ebpf.CallImm(ebpf.HelperMapLookupElem), ebpf.JneImm(r0, 0, 1), ebpf.Exit()}
		return append(append(insns, move...), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
	packet := func(move ...ebpf.Instruction) []ebpf.Instruction {
		insns := []ebpf.Instruction{ebpf.LdxW(r2, r1, 76), ebpf.LdxW(r3, r1, 80), ebpf.Mov64Reg(r4, r2), ebpf.Add64Imm(r4, 8),
			ebpf.JleReg(r4, r3, 2), ebpf.Mov64Imm(r0, 0), ebpf.Exit()}
		return append(append(insns, move...), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
	const unbounded = "unbounded memory access"
	for _, tc := range []struct {
		name  string
		insns []ebpf.Instruction

		// old and new are parts of the refusals of Linux 7.0 and of 7.1
		// on, empty for a program that is accepted.
		old, new string
	}{
		{name: "value moved below its start", insns: value(ebpf.Add64Imm(r0, -1), ebpf.LdxB(r2, r0, 8)), new: unbounded},
		{name: "value stored through the moved pointer", insns: value(ebpf.Add64Imm(r0, -8), ebpf.StB(r0, 8, 1)), new: unbounded},
		{name: "value moved below and back", insns: value(ebpf.Add64Imm(r0, -4), ebpf.Add64Imm(r0, 6), ebpf.LdxB(r2, r0, 0))},
		{name: "value moved below a variable offset", insns: value(ebpf.Add64Reg(r0, r6), ebpf.Add64Imm(r0, -1), ebpf.LdxB(r2, r0, 8)), new: unbounded},
		{name: "value moved below, then by a variable past it", insns: value(ebpf.Add64Imm(r0, -1), ebpf.Add64Imm(r6, 1), ebpf.Add64Reg(r0, r6), ebpf.LdxB(r2, r0, 0))},
		// Linux 7.1 loads this one; the package keeps the refusal of 7.0.
		{name: "variable subtracted from a moved value", insns: value(ebpf.Add64Imm(r0, 8), ebpf.Sub64Reg(r0, r6), ebpf.LdxB(r2, r0, 0)), old: unbounded, new: unbounded},
		{name: "packet pointer moved below the data", insns: packet(ebpf.Add64Imm(r2, -1), ebpf.LdxB(r0, r2, 8)), new: unbounded},
		{name: "packet pointer moved below the data and back", insns: packet(ebpf.Add64Imm(r2, -4), ebpf.Add64Imm(r2, 6), ebpf.LdxB(r0, r2, 0))},
	} {
		for _, k := range []struct {
			minor uint16
			major uint16
			want  string
		}{{major: 7, minor: 0, want: tc.old}, {major: 7, minor: 1, want: tc.new}, {major: 7, minor: 3, want: tc.new}, {major: 7, minor: 4, want: tc.new}} {
			p := &Program{Instructions: tc.insns, Type: progs.TypeSchedCLS, GPL: true, Maps: []MapSpec{
				{Type: maps.TypeArray, KeySize: 4, ValueSize: 16, MaxEntries: 1},
			}}
			_, err := Verify(p, onKernel(k.major, k.minor)...)
			if k.want == "" && err != nil || k.want != "" && (err == nil || !strings.Contains(err.Error(), k.want)) {
				t.Errorf("%s on %d.%d: got %v, want %q", tc.name, k.major, k.minor, err, k.want)
			}
		}
	}
}
