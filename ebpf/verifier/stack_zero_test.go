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
		{"next to a value with bounds", join(ins(ebpf.LdxW(r7, r1, 0), ebpf.StDW(r10, -8, 0), ebpf.StxB(r10, r7, -8)), use(-4)),
			map[string]bool{"5.10": false, "6.1": false, "6.6": true, "6.12": false, "7.3": false}},
		{"next to an unknown value", join(ins(ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.StDW(r10, -8, 0), ebpf.StxB(r10, r0, -8)), use(-4)),
			map[string]bool{"5.4": false, "5.10": false, "6.1": false, "6.6": true, "6.12": false, "7.3": false}},
		{"next to a value that is unknown on the first path", join(ins(ebpf.StDW(r10, -8, 0), ebpf.LdxW(r8, r1, 0), ebpf.JltImm(r8, 10, 3),
			ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.Mov64Reg(r7, r0), ebpf.JA(2), ebpf.Mov64Reg(r7, r8), ebpf.And64Imm(r7, 7),
			ebpf.StxW(r10, r7, -8)), use(-4)),
			map[string]bool{"5.10": false, "6.1": false, "6.6": true, "6.12": false, "7.3": false}},
		{"next to an overwritten byte", join(ins(ebpf.StDW(r10, -8, 0), ebpf.StB(r10, -1, 1)), use(-8)),
			map[string]bool{"5.10": true, "6.1": true, "6.6": true, "6.12": false, "7.3": false}},
		{"from a register, next to an overwritten byte", join(ins(ebpf.Mov64Imm(r7, 0), ebpf.StxDW(r10, r7, -8), ebpf.StB(r10, -1, 1)), use(-8)),
			map[string]bool{"5.4": true, "5.10": true, "6.1": true, "6.6": false, "7.3": false}},
		{"a map value load", ins(ebpf.LdMapValue(r1, 0, 0), ebpf.LdxB(r0, r1, 0), ebpf.Exit()),
			map[string]bool{"4.19": false, "5.4": true}},
		{"a map value load that is never reached", ins(ebpf.Mov64Imm(r0, 0), ebpf.JeqImm(r0, 0, 2), ebpf.LdMapValue(r1, 0, 0), ebpf.Exit()),
			map[string]bool{"4.19": false, "5.4": true}},
		{"an offset past the map value that is never reached",
			ins(ebpf.Mov64Imm(r0, 0), ebpf.JeqImm(r0, 0, 2), ebpf.LdMapValue(r1, 0, 1), ebpf.Exit()),
			map[string]bool{"4.19": false, "5.4": false, "7.3": false}},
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

// TestDoubleWordSpillBounds stores a scalar in a whole stack slot, loads it
// back and uses it as an offset into a map value. Before Linux 5.10 only a
// constant keeps its value on the way.
func TestDoubleWordSpillBounds(t *testing.T) {
	val := []MapSpec{{Name: "val", Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1}}
	random := ins(ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.Mov64Reg(r7, r0))
	for _, c := range []struct {
		name  string
		value []ebpf.Instruction // sets R7
		old   bool               // accepted before 5.10
	}{
		{"constant", ins(ebpf.Mov64Imm(r7, 7)), true},
		{"equal to a constant", append(random[:2:2], ebpf.JeqImm(r7, 7, 2), ebpf.Mov64Imm(r0, 0), ebpf.Exit()), true},
		{"masked", append(random[:2:2], ebpf.And64Imm(r7, 7)), false},
		{"compared", append(random[:2:2], ebpf.JleImm(r7, 7, 2), ebpf.Mov64Imm(r0, 0), ebpf.Exit()), false},
	} {
		insns := append(c.value, ebpf.StxDW(r10, r7, -8), ebpf.LdxDW(r8, r10, -8),
			ebpf.StW(r10, -12, 0), ebpf.LdMapFD(r1, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -12),
			ebpf.CallImm(ebpf.HelperMapLookupElem), ebpf.JneImm(r0, 0, 2), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
			ebpf.Add64Reg(r0, r8), ebpf.LdxB(r0, r0, 0), ebpf.Exit())
		for k, accept := range map[string]bool{"4.19": c.old, "5.4": c.old, "5.10": true, "7.3": true} {
			t.Run(c.name+" on "+k, func(t *testing.T) {
				_, err := Verify(&Program{Instructions: insns, Type: progs.TypeSchedCLS, GPL: true, Maps: val}, WithKernel(kernelOf(t, k)))
				if (err == nil) != accept {
					t.Errorf("accepted %v, want %v (%v)", err == nil, accept, err)
				}
			})
		}
	}
}

// TestNarrowSpillKeepsBounds stores a value below 8 in a part of a stack slot
// and uses what it reads back as an offset into a map value of 8 bytes.
func TestNarrowSpillKeepsBounds(t *testing.T) {
	eight := []MapSpec{{Name: "eight", Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1}}
	type access func(dst, src ebpf.Register, off int16) ebpf.Instruction
	for _, c := range []struct {
		name        string
		store, load access
		off         int16
		accept      map[string]bool // by kernel
	}{
		{"word", ebpf.StxW, ebpf.LdxW, -8, map[string]bool{"4.19": false, "5.4": false, "5.10": true, "6.1": true, "7.3": true}},
		{"half word", ebpf.StxH, ebpf.LdxH, -8, map[string]bool{"5.4": false, "5.10": true, "6.1": true, "7.3": true}},
		{"byte", ebpf.StxB, ebpf.LdxB, -8, map[string]bool{"5.4": false, "5.10": true, "6.1": true, "7.3": true}},
		{"upper word", ebpf.StxW, ebpf.LdxW, -4, map[string]bool{"5.10": false, "6.1": false, "7.3": false}},
	} {
		for k, accept := range c.accept {
			t.Run(c.name+" on "+k, func(t *testing.T) {
				insns := ins(ebpf.LdxW(r7, r1, 0), ebpf.And64Imm(r7, 7), c.store(r10, r7, c.off), c.load(r8, r10, c.off),
					ebpf.LdMapValue(r1, 0, 0), ebpf.Add64Reg(r1, r8), ebpf.LdxB(r0, r1, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
				_, err := Verify(&Program{Instructions: insns, Type: progs.TypeSchedCLS, GPL: true, Maps: eight}, WithKernel(kernelOf(t, k)))
				if (err == nil) != accept {
					t.Errorf("accepted %v, want %v (%v)", err == nil, accept, err)
				}
			})
		}
	}
}
