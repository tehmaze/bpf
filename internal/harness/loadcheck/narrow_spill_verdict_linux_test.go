//go:build linux

package loadcheck

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// TestOracleNarrowSpillNeighbors looks at what a narrow spill over a double
// word of zeros leaves of the zeros next to it, and whether a comparison of a
// copy narrows the spilled value.
func TestOracleNarrowSpillNeighbors(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	one := MapSpec{Name: "one", Type: maps.TypeArray, KeySize: 4, ValueSize: 1, MaxEntries: 1}
	page := MapSpec{Name: "page", Type: maps.TypeArray, KeySize: 4, ValueSize: 4096, MaxEntries: 1}
	values := []struct {
		name string
		in   []ebpf.Instruction
	}{
		{"constant", []ebpf.Instruction{ebpf.Mov64Imm(cR8, 5)}},
		{"masked to 16 bits", []ebpf.Instruction{ebpf.Mov64Reg(cR8, cR0), ebpf.And64Imm(cR8, 0xffff)}},
		{"masked to 32 bits", []ebpf.Instruction{ebpf.Mov32Reg(cR8, cR0)}},
		{"not negative", []ebpf.Instruction{ebpf.Mov64Reg(cR8, cR0), ebpf.JsgeImm(cR8, 0, 2), ebpf.Mov64Imm(cR0, 0), ebpf.Exit()}},
		{"at least 1", []ebpf.Instruction{ebpf.Mov64Reg(cR8, cR0), ebpf.JgeImm(cR8, 1, 2), ebpf.Mov64Imm(cR0, 0), ebpf.Exit()}},
		{"unknown", []ebpf.Instruction{ebpf.Mov64Reg(cR8, cR0)}},
	}
	stores := []struct {
		name string
		in   ebpf.Instruction
	}{{"word", ebpf.StxW(cR10, cR8, -8)}, {"half word", ebpf.StxH(cR10, cR8, -8)}, {"byte", ebpf.StxB(cR10, cR8, -8)}}
	use := []ebpf.Instruction{ebpf.LdMapValue(cR1, 0, 0), ebpf.Add64Reg(cR1, cR9), ebpf.LdxB(cR0, cR1, 0), ebpf.Mov64Imm(cR0, 0), ebpf.Exit()}
	check := func(name string, m MapSpec, parts ...[]ebpf.Instruction) {
		insns := []ebpf.Instruction{ebpf.CallImm(ebpf.HelperGetPrandomU32)}
		for _, p := range parts {
			insns = append(insns, p...)
		}
		t.Run(name, func(t *testing.T) {
			cilCheck(t, k, rel, cilCase{helper: "narrow", name: name, env: cilEnvNamed("sched_cls"), license: "GPL", maps: []MapSpec{m}, insns: insns})
		})
	}
	for _, v := range values {
		for _, s := range stores {
			for _, l := range []struct {
				name string
				in   ebpf.Instruction
			}{{"byte 7", ebpf.LdxB(cR9, cR10, -1)}, {"word 1", ebpf.LdxW(cR9, cR10, -4)}} {
				check(s.name+" "+v.name+" over zeros, load "+l.name, one, v.in,
					[]ebpf.Instruction{ebpf.StDW(cR10, -8, 0), s.in, l.in}, use)
			}
		}
		check("word "+v.name+", copied, copy compared after the store", page, v.in,
			[]ebpf.Instruction{ebpf.Mov64Reg(cR7, cR8), ebpf.StxW(cR10, cR8, -8), ebpf.JleImm(cR7, 4095, 2), ebpf.Mov64Imm(cR0, 0), ebpf.Exit(), ebpf.LdxW(cR9, cR10, -8)}, use)
	}
}
