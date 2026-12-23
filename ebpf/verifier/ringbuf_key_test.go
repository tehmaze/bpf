package verifier

import (
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestRingbufMemoryKey uses memory of the ring buffer as a map key.
func TestRingbufMemoryKey(t *testing.T) {
	insns := build(t, func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapFD(r1, 1), ebpf.Mov64Imm(r2, 8), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(ebpf.HelperRingbufReserve))
		a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
		a.Emit(ebpf.Mov64Reg(r6, r0), ebpf.StDW(r6, 0, 0), ebpf.LdMapFD(r1, 0), ebpf.Mov64Reg(r2, r6), ebpf.CallImm(ebpf.HelperMapLookupElem))
		a.Emit(ebpf.Mov64Reg(r1, r6), ebpf.Mov64Imm(r2, 0), ebpf.CallImm(ebpf.HelperRingbufDiscard))
		a.Label("out")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	})
	ms := []MapSpec{{Type: maps.TypeHash, KeySize: 4, ValueSize: 8, MaxEntries: 1}, {Type: maps.TypeRingBuf, MaxEntries: 4096}}
	for minor, ok := range map[uint16]bool{1: false, 6: true} {
		_, err := Verify(&Program{Instructions: insns, Type: progs.TypeSchedCLS, Maps: ms, GPL: true}, WithKernel(bpf.KernelVersion{Major: 6, Minor: minor}))
		if (err == nil) != ok {
			t.Errorf("Linux 6.%d: err = %v, want ok = %v", minor, err, ok)
		}
	}
}
