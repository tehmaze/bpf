//go:build linux

package loadcheck

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// TestOracleDoubleWordSpill stores a scalar in a whole stack slot, reads all or
// a part of it back, and uses that as an offset into a map value that is just
// large enough for the bounds.
func TestOracleDoubleWordSpill(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	random := ebpf.CallImm(ebpf.HelperGetPrandomU32)
	exit := []ebpf.Instruction{ebpf.Mov64Imm(cR0, 0), ebpf.Exit()}
	values := []struct {
		name string
		size uint32 // of the map value
		in   []ebpf.Instruction
	}{
		{"zero", 1, []ebpf.Instruction{ebpf.Mov64Imm(cR8, 0)}},
		{"constant", 8, []ebpf.Instruction{ebpf.Mov64Imm(cR8, 7)}},
		{"negative constant", 8, []ebpf.Instruction{ebpf.Mov64Imm(cR8, -1)}},
		{"masked", 8, []ebpf.Instruction{random, ebpf.Mov64Reg(cR8, cR0), ebpf.And64Imm(cR8, 7)}},
		{"compared", 8, append([]ebpf.Instruction{random, ebpf.Mov64Reg(cR8, cR0), ebpf.JleImm(cR8, 7, 2)}, exit...)},
		{"equal to a constant", 8, append([]ebpf.Instruction{random, ebpf.Mov64Reg(cR8, cR0), ebpf.JeqImm(cR8, 7, 2)}, exit...)},
		{"masked to zero", 1, []ebpf.Instruction{random, ebpf.Mov64Reg(cR8, cR0), ebpf.And64Imm(cR8, 0)}},
		{"unknown", 8, []ebpf.Instruction{random, ebpf.Mov64Reg(cR8, cR0)}},
	}
	overs := []struct {
		name string
		in   []ebpf.Instruction
	}{
		{"", nil},
		{", then byte 7 set to 0", []ebpf.Instruction{ebpf.StB(cR10, -1, 0)}},
		{", then a helper call", []ebpf.Instruction{random}},
	}
	loads := []struct {
		name string
		in   []ebpf.Instruction
	}{
		{"double word", []ebpf.Instruction{ebpf.LdxDW(cR9, cR10, -8)}},
		{"word 0", []ebpf.Instruction{ebpf.LdxW(cR9, cR10, -8)}},
		{"byte 0", []ebpf.Instruction{ebpf.LdxB(cR9, cR10, -8)}},
		{"word 1", []ebpf.Instruction{ebpf.LdxW(cR9, cR10, -4)}},
		{"double word, checked for a lower bound", append([]ebpf.Instruction{ebpf.LdxDW(cR9, cR10, -8), ebpf.JsgeImm(cR9, 0, 2)}, exit...)},
		{"double word, checked for an upper bound", append([]ebpf.Instruction{ebpf.LdxDW(cR9, cR10, -8), ebpf.JleImm(cR9, 7, 2)}, exit...)},
	}
	for _, v := range values {
		m := MapSpec{Name: "val", Type: maps.TypeArray, KeySize: 4, ValueSize: v.size, MaxEntries: 1}
		for _, o := range overs {
			for _, l := range loads {
				insns := append(append(append([]ebpf.Instruction{}, v.in...), ebpf.StxDW(cR10, cR8, -8)), o.in...)
				insns = append(append(insns, l.in...), ebpf.LdMapValue(cR1, 0, 0), ebpf.Add64Reg(cR1, cR9), ebpf.LdxB(cR0, cR1, 0))
				insns = append(insns, exit...)
				name := "double word, " + v.name + o.name + ", load " + l.name
				t.Run(name, func(t *testing.T) {
					cilCheck(t, k, rel, cilCase{helper: "spill", name: name, env: cilEnvNamed("sched_cls"), license: "GPL",
						maps: []MapSpec{m}, insns: insns})
				})
			}
		}
	}
	// Linux 4.19 has no direct map values.
	for _, v := range values[1:7] {
		for _, l := range loads[:1] {
			insns := append(append([]ebpf.Instruction{ebpf.Mov64Reg(cR6, cR1), ebpf.StDW(cR10, -16, 0), ebpf.StDW(cR10, -24, 0)}, v.in...), ebpf.StxDW(cR10, cR8, -8))
			insns = append(append(insns, l.in...), ebpf.StW(cR10, -28, 0), ebpf.LdMapFD(cR1, 0), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -28),
				ebpf.CallImm(ebpf.HelperMapLookupElem), ebpf.JneImm(cR0, 0, 2))
			insns = append(append(insns, exit...), ebpf.Add64Reg(cR0, cR9), ebpf.LdxB(cR0, cR0, 0))
			insns = append(insns, exit...)
			name := "double word, " + v.name + ", offset into a looked up value"
			m := MapSpec{Name: "val", Type: maps.TypeArray, KeySize: 4, ValueSize: v.size, MaxEntries: 1}
			t.Run(name, func(t *testing.T) {
				cilCheck(t, k, rel, cilCase{helper: "spill", name: name, env: cilEnvNamed("sched_cls"), license: "GPL",
					maps: []MapSpec{m}, insns: insns})
			})
		}
	}
}
