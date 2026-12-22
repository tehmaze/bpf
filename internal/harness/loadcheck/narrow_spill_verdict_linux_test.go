//go:build linux

package loadcheck

import (
	"fmt"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// TestOracleNarrowSpill stores a scalar with known bounds in 1, 2 or 4 bytes
// of the stack, reads it back, and uses it as an offset into a map value that
// is just large enough for the bounds.
func TestOracleNarrowSpill(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	random := []ebpf.Instruction{ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.Mov64Reg(cR8, cR0)}
	// atMost ends the program unless R8 is at most n.
	atMost := func(n int32) []ebpf.Instruction {
		return []ebpf.Instruction{ebpf.JleImm(cR8, n, 2), ebpf.Mov64Imm(cR0, 0), ebpf.Exit()}
	}
	join := func(parts ...[]ebpf.Instruction) (all []ebpf.Instruction) {
		for _, p := range parts {
			all = append(all, p...)
		}
		return all
	}
	sizes := []struct {
		name  string
		max   int32
		store func(dst, src ebpf.Register, off int16) ebpf.Instruction
		load  func(dst, src ebpf.Register, off int16) ebpf.Instruction
	}{
		{"word", 0xfff, ebpf.StxW, ebpf.LdxW},
		{"half word", 0xfff, ebpf.StxH, ebpf.LdxH},
		{"byte", 0x7f, ebpf.StxB, ebpf.LdxB},
	}
	for _, s := range sizes {
		val := MapSpec{Name: "val", Type: maps.TypeArray, KeySize: 4, ValueSize: uint32(s.max) + 1, MaxEntries: 1}
		values := []struct {
			name string
			in   []ebpf.Instruction
		}{
			{"constant", []ebpf.Instruction{ebpf.Mov64Imm(cR8, s.max)}},
			{"masked", append(join(random), ebpf.And64Imm(cR8, s.max))},
			{"compared", join(random, atMost(s.max))},
			{"unknown", random},
			{"masked, plus 1 << 32", append(join(random), ebpf.And64Imm(cR8, s.max), ebpf.LdImm64(cR7, 1<<32), ebpf.Add64Reg(cR8, cR7))},
			{"compared after the store", nil},
			{"at most 1 << 40", append(join(random), ebpf.LdImm64(cR7, 1<<40), ebpf.JleReg(cR8, cR7, 2), ebpf.Mov64Imm(cR0, 0), ebpf.Exit())},
		}
		for _, v := range values {
			for _, at := range []struct {
				name string
				off  int16
			}{{"fp-8", -8}, {"fp-4", -4}} {
				for _, over := range []string{"", ", over a double word", ", then the next word"} {
					for _, l := range sizes {
						if l.max > s.max || l.name == "half word" && s.name == "word" && at.off != -8 {
							continue
						}
						in := v.in
						if in == nil {
							in = random
						}
						insns := join(in)
						if over == ", over a double word" {
							insns = append(insns, ebpf.StDW(cR10, -8, 0))
						}
						insns = append(insns, s.store(cR10, cR8, at.off))
						if over == ", then the next word" {
							insns = append(insns, ebpf.StW(cR10, -12-at.off, 1))
						}
						if v.in == nil {
							insns = append(insns, atMost(s.max)...)
						}
						insns = append(insns, l.load(cR9, cR10, at.off), ebpf.LdMapValue(cR1, 0, 0),
							ebpf.Add64Reg(cR1, cR9), ebpf.LdxB(cR0, cR1, 0), ebpf.Mov64Imm(cR0, 0), ebpf.Exit())
						name := s.name + " at " + at.name + ", " + v.name + over + ", load " + l.name
						t.Run(name, func(t *testing.T) {
							cilCheck(t, k, rel, cilCase{helper: "narrow", name: name, env: cilEnvNamed("sched_cls"), license: "GPL",
								maps: []MapSpec{val}, insns: insns})
						})
					}
				}
			}
		}
	}
}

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
	check := func(name string, stricter bool, m MapSpec, parts ...[]ebpf.Instruction) {
		insns := []ebpf.Instruction{ebpf.CallImm(ebpf.HelperGetPrandomU32)}
		for _, p := range parts {
			insns = append(insns, p...)
		}
		t.Run(name, func(t *testing.T) {
			cilCheck(t, k, rel, cilCase{helper: "narrow", name: name, env: cilEnvNamed("sched_cls"), license: "GPL", maps: []MapSpec{m}, insns: insns, stricter: stricter})
		})
	}
	for _, v := range values {
		for _, s := range stores {
			for _, l := range []struct {
				name string
				in   ebpf.Instruction
			}{{"byte 7", ebpf.LdxB(cR9, cR10, -1)}, {"word 1", ebpf.LdxW(cR9, cR10, -4)}} {
				// Linux 5.10 to 6.1 keep the zeros next to an unknown value.
				check(s.name+" "+v.name+" over zeros, load "+l.name, v.name == "unknown" && !k.AtLeast(bpf.KernelVersion{Major: 6, Minor: 6}), one, v.in,
					[]ebpf.Instruction{ebpf.StDW(cR10, -8, 0), s.in, l.in}, use)
			}
		}
		check("word "+v.name+", copied, copy compared after the store", false, page, v.in,
			[]ebpf.Instruction{ebpf.Mov64Reg(cR7, cR8), ebpf.StxW(cR10, cR8, -8), ebpf.JleImm(cR7, 4095, 2), ebpf.Mov64Imm(cR0, 0), ebpf.Exit(), ebpf.LdxW(cR9, cR10, -8)}, use)
	}
	// The value is unknown on one path and has bounds on the other. The kernel
	// may or may not look at the second path after the first.
	unknown := []ebpf.Instruction{ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.Mov64Reg(cR7, cR0)}
	bounded := []ebpf.Instruction{ebpf.Mov64Reg(cR7, cR8), ebpf.And64Imm(cR7, 7)}
	for _, s := range stores {
		s.in.Src = cR7
		for filler := range 6 {
			for _, first := range []string{"unknown", "bounded"} {
				a, b := unknown, bounded
				if first == "bounded" {
					a, b = bounded, unknown
				}
				start := []ebpf.Instruction{ebpf.StDW(cR10, -8, 0), ebpf.Mov32Reg(cR8, cR0)}
				for i := range filler {
					start = append(start, ebpf.JltImm(cR8, int32(100+i), 0))
				}
				start = append(start, ebpf.JltImm(cR8, 10, 3))
				check(fmt.Sprintf("%s over zeros, %s on the first path, %d branches before", s.name, first, filler), true, one,
					start, a, []ebpf.Instruction{ebpf.JA(2)}, b, []ebpf.Instruction{s.in, ebpf.LdxB(cR9, cR10, -4)}, use)
			}
		}
	}
}
