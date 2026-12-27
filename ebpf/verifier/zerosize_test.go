package verifier

import (
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestZeroSizeMemory checks that a helper gets no pointer to outside a region,
// also with a size of zero.
func TestZeroSizeMemory(t *testing.T) {
	const size = 40
	ms := append(testMaps(), MapSpec{Name: "zero", Type: maps.TypeArray, KeySize: 4, ValueSize: size, MaxEntries: 1, HasSpinLock: true, SpinLockOff: 8})
	zeroMap := int32(len(ms) - 1)
	for _, tc := range []struct {
		name string
		ptr  []ebpf.Instruction
		off  int32
		ok   bool
	}{
		{"start of a map value", []ebpf.Instruction{ebpf.LdMapValue(r1, zeroMap, 0)}, 0, true},
		{"end of a map value", []ebpf.Instruction{ebpf.LdMapValue(r1, zeroMap, 0)}, size, true},
		{"past a map value", []ebpf.Instruction{ebpf.LdMapValue(r1, zeroMap, 0)}, size + 1, false},
		{"before a map value", []ebpf.Instruction{ebpf.LdMapValue(r1, zeroMap, 0)}, -1, false},
		{"start of a lock", []ebpf.Instruction{ebpf.LdMapValue(r1, zeroMap, 0)}, 8, true},
		{"inside a lock", []ebpf.Instruction{ebpf.LdMapValue(r1, zeroMap, 0)}, 9, false},
		{"bottom of the stack", []ebpf.Instruction{ebpf.Mov64Reg(r1, r10)}, -512, true},
		{"below the stack", []ebpf.Instruction{ebpf.Mov64Reg(r1, r10)}, -520, false},
		{"top of the stack", []ebpf.Instruction{ebpf.Mov64Reg(r1, r10)}, 0, false},
	} {
		insns := append(tc.ptr, ebpf.Add64Imm(r1, tc.off), ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r3, 0),
			ebpf.CallImm(ebpf.HelperProbeReadKernel), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		_, err := Verify(&Program{Instructions: insns, Type: progs.TypeSchedCLS, Maps: ms, GPL: true}, WithKernel(bpf.KernelVersion{Major: 7, Minor: 3}))
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v, want accepted=%v", tc.name, err, tc.ok)
		}
	}
}
