package verifier

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestStackZeros loads a stack byte that was stored as zero and uses it as an
// offset into a map value of one byte, which is fine only while the byte is
// known to be zero.
func TestStackZeros(t *testing.T) {
	one := []MapSpec{{Name: "one", Type: maps.TypeArray, KeySize: 4, ValueSize: 1, MaxEntries: 1}}
	use := func(off int16) []ebpf.Instruction {
		return ins(ebpf.LdxB(r7, r10, off), ebpf.LdMapValue(r1, 0, 0), ebpf.Add64Reg(r1, r7), ebpf.LdxB(r0, r1, 0),
			ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
	// at points R8 at fp-16, or at fp-16 or fp-8.
	at := func(variable bool) []ebpf.Instruction {
		p := ins(ebpf.Mov64Reg(r6, r1), ebpf.StDW(r10, -16, 0), ebpf.StDW(r10, -8, 0), ebpf.Mov64Reg(r8, r10), ebpf.Add64Imm(r8, -16))
		if variable {
			p = append(p, ebpf.LdxW(r3, r6, 0), ebpf.And64Imm(r3, 8), ebpf.Add64Reg(r8, r3))
		}
		return p
	}
	fill := ins(ebpf.Mov64Reg(r1, r6), ebpf.Mov64Imm(r2, 0), ebpf.Mov64Reg(r3, r8), ebpf.Mov64Imm(r4, 8), ebpf.CallImm(ebpf.HelperSkbLoadBytes))
	read := ins(ebpf.Mov64Reg(r1, r8), ebpf.Mov64Imm(r2, 8), ebpf.Mov64Imm(r3, 0), ebpf.Mov64Imm(r4, 0), ebpf.Mov64Imm(r5, 0),
		ebpf.CallImm(ebpf.HelperCsumDiff))
	join := func(parts ...[]ebpf.Instruction) (p []ebpf.Instruction) {
		for _, part := range parts {
			p = append(p, part...)
		}
		return p
	}
	for _, c := range []struct {
		name   string
		insns  []ebpf.Instruction
		accept map[string]bool // by kernel
	}{
		{"filled by a helper", join(at(false), fill, use(-16)),
			map[string]bool{"5.10": false, "6.6": false, "6.18": false, "7.3": false}},
		{"filled by a helper at a variable offset", join(at(true), fill, use(-16)),
			map[string]bool{"5.10": false, "6.6": false, "6.18": false, "7.3": false}},
		{"read by a helper", join(at(false), read, use(-16)),
			map[string]bool{"5.10": false, "6.12": false, "6.18": true, "7.3": true}},
		{"read by a helper at a variable offset", join(at(true), read, use(-16)),
			map[string]bool{"5.10": false, "6.12": false, "6.18": true, "7.3": true}},
		{"next to a constant", join(ins(ebpf.StDW(r10, -8, 0), ebpf.StB(r10, -8, 1)), use(-4)),
			map[string]bool{"5.10": false, "6.1": false, "6.6": true, "6.12": false, "7.3": false}},
		{"next to an overwritten byte", join(ins(ebpf.StDW(r10, -8, 0), ebpf.StB(r10, -1, 1)), use(-8)),
			map[string]bool{"5.10": true, "6.1": true, "6.6": true, "6.12": false, "7.3": false}},
		{"from a register, next to an overwritten byte", join(ins(ebpf.Mov64Imm(r7, 0), ebpf.StxDW(r10, r7, -8), ebpf.StB(r10, -1, 1)), use(-8)),
			map[string]bool{"5.4": true, "5.10": true, "6.1": true, "6.6": false, "7.3": false}},
		{"a map value load", ins(ebpf.LdMapValue(r1, 0, 0), ebpf.LdxB(r0, r1, 0), ebpf.Exit()),
			map[string]bool{"4.19": false, "5.4": true}},
	} {
		for k, accept := range c.accept {
			t.Run(c.name+" on "+k, func(t *testing.T) {
				_, err := Verify(&Program{Instructions: c.insns, Type: progs.TypeSchedCLS, GPL: true, Maps: one}, WithKernel(kernelOf(t, k)))
				if (err == nil) != accept {
					t.Errorf("accepted %v, want %v (%v)", err == nil, accept, err)
				}
			})
		}
	}
}
