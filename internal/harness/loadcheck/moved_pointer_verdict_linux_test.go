//go:build linux

package loadcheck

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestOracleMovedPointers loads accesses through pointers that a constant moved
// below the start of their region. Every access is within the region. Linux 7.1
// wants the whole offset of a pointer not to be negative.
func TestOracleMovedPointers(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	specs := []MapSpec{{Name: "a", Type: maps.TypeArray, KeySize: 4, ValueSize: 16, MaxEntries: 1}}
	value := func(move ...ebpf.Instruction) []ebpf.Instruction {
		insns := []ebpf.Instruction{ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.Mov64Reg(cR6, cR0), ebpf.And64Imm(cR6, 3),
			ebpf.StW(cR10, -4, 0), ebpf.LdMapFD(cR1, 0), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -4),
			ebpf.CallImm(ebpf.HelperMapLookupElem), ebpf.JneImm(cR0, 0, 1), ebpf.Exit()}
		return append(append(insns, move...), ebpf.Mov64Imm(cR0, 0), ebpf.Exit())
	}
	packet := func(move ...ebpf.Instruction) []ebpf.Instruction {
		insns := []ebpf.Instruction{ebpf.LdxW(cR2, cR1, 76), ebpf.LdxW(cR3, cR1, 80), ebpf.Mov64Reg(ebpf.R4, cR2), ebpf.Add64Imm(ebpf.R4, 8),
			ebpf.JleReg(ebpf.R4, cR3, 2), ebpf.Mov64Imm(cR0, 0), ebpf.Exit()}
		return append(append(insns, move...), ebpf.Mov64Imm(cR0, 0), ebpf.Exit())
	}
	cases := []struct {
		name  string
		insns []ebpf.Instruction
	}{
		{"value moved below its start", value(ebpf.Add64Imm(cR0, -1), ebpf.LdxB(cR2, cR0, 8))},
		{"value stored through the moved pointer", value(ebpf.Add64Imm(cR0, -8), ebpf.StB(cR0, 8, 1))},
		{"value moved below and back", value(ebpf.Add64Imm(cR0, -4), ebpf.Add64Imm(cR0, 6), ebpf.LdxB(cR2, cR0, 0))},
		{"value moved below a variable offset", value(ebpf.Add64Reg(cR0, cR6), ebpf.Add64Imm(cR0, -1), ebpf.LdxB(cR2, cR0, 8))},
		{"value moved below, then by a variable past it", value(ebpf.Add64Imm(cR0, -1), ebpf.Add64Imm(cR6, 1), ebpf.Add64Reg(cR0, cR6), ebpf.LdxB(cR2, cR0, 0))},
		{"variable subtracted from a moved value", value(ebpf.Add64Imm(cR0, 8), ebpf.Sub64Reg(cR0, cR6), ebpf.LdxB(cR2, cR0, 0))},
		{"packet pointer moved below the data", packet(ebpf.Add64Imm(cR2, -1), ebpf.LdxB(cR0, cR2, 8))},
		{"packet pointer moved below the data and back", packet(ebpf.Add64Imm(cR2, -4), ebpf.Add64Imm(cR2, 6), ebpf.LdxB(cR0, cR2, 0))},
	}
	for _, c := range cases {
		// The package keeps the older refusal of the one case that only
		// the newer releases load.
		traceProbe{name: c.name, typ: progs.TypeSchedCLS, insns: c.insns, maps: specs,
			stricter: c.name == "variable subtracted from a moved value"}.check(t, k, rel, nil)
	}
}
