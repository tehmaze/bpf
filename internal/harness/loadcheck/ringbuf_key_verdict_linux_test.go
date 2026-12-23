//go:build linux

package loadcheck

import (
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// TestOracleRingbufMemKey passes memory of the ring buffer as a map key and as a
// map value.
func TestOracleRingbufMemKey(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	if !k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 10}) {
		t.Skipf("Linux %s was not measured", rel)
	}
	ms := []MapSpec{
		{Name: "hash", Type: maps.TypeHash, KeySize: 4, ValueSize: 16, MaxEntries: 1},
		{Name: "rb", Type: maps.TypeRingBuf, MaxEntries: 4096},
	}
	for _, c := range []struct {
		name string
		args []ebpf.Instruction
	}{
		{"lookup, as the key", []ebpf.Instruction{ebpf.Mov64Reg(cR2, cR7), ebpf.CallImm(ebpf.HelperMapLookupElem)}},
		{"update, as the key", []ebpf.Instruction{ebpf.Mov64Reg(cR2, cR7), ebpf.Mov64Reg(cR3, cR10), ebpf.Add64Imm(cR3, -16), ebpf.Mov64Imm(cR4, 0), ebpf.CallImm(ebpf.HelperMapUpdateElem)}},
		{"update, as the value", []ebpf.Instruction{ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -16), ebpf.Mov64Reg(cR3, cR7), ebpf.Mov64Imm(cR4, 0), ebpf.CallImm(ebpf.HelperMapUpdateElem)}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var a ebpf.Assembler
			a.Emit(ebpf.StDW(cR10, -8, 0), ebpf.StDW(cR10, -16, 0), ebpf.LdMapFD(cR1, 1), ebpf.Mov64Imm(cR2, 16), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperRingbufReserve))
			a.Jump(ebpf.JeqImm(cR0, 0, 0), "out")
			a.Emit(ebpf.Mov64Reg(cR7, cR0), ebpf.StDW(cR7, 0, 0), ebpf.StDW(cR7, 8, 0), ebpf.LdMapFD(cR1, 0))
			a.Emit(c.args...)
			a.Emit(ebpf.Mov64Reg(cR1, cR7), ebpf.Mov64Imm(cR2, 0), ebpf.CallImm(ebpf.HelperRingbufDiscard))
			a.Label("out")
			a.Emit(ebpf.Mov64Imm(cR0, 0), ebpf.Exit())
			insns, err := a.Assemble()
			if err != nil {
				t.Fatal(err)
			}
			cilCheck(t, k, rel, cilCase{helper: "ringbufkey", name: c.name, env: cilEnvNamed("sched_cls"), license: "GPL", maps: ms, insns: insns})
		})
	}
}
