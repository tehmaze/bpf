//go:build linux

package loadcheck

import (
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// TestOracleSpillLink stores a scalar on the stack, reads it back into a
// register and compares that. It then uses a second copy of the scalar as an
// offset, which is only in bounds when the comparison counts for the copy too.
func TestOracleSpillLink(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	val := MapSpec{Name: "val", Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1}
	random := ebpf.CallImm(ebpf.HelperGetPrandomU32)
	type access = func(dst, src ebpf.Register, off int16) ebpf.Instruction
	sizes := []struct {
		name        string
		store, load access
	}{
		{"double word", ebpf.StxDW, ebpf.LdxDW},
		{"word", ebpf.StxW, ebpf.LdxW},
		{"half word", ebpf.StxH, ebpf.LdxH},
		{"byte", ebpf.StxB, ebpf.LdxB},
	}
	// Enough jumps and instructions for the kernel to store a state.
	var jumps []ebpf.Instruction
	for i := range 12 {
		jumps = append(jumps, random, ebpf.JeqImm(cR0, int32(i), 0))
	}
	for _, s := range sizes {
		for _, l := range sizes {
			for _, m := range []struct {
				name string
				mask int32
			}{{"15", 15}, {"0xffff", 0xffff}, {"0x7fffffff", 0x7fffffff}, {"none", -1}} {
				for _, source := range []string{"kept", "overwritten"} {
					for _, between := range []string{"nothing", "jumps", "a callback"} {
						for _, use := range []string{"the slot", "another register read before", "another slot", "the source"} {
							if use == "the source" && source == "overwritten" {
								continue
							}
							if between == "a callback" && !k.AtLeast(bpf.KernelVersion{Major: 6, Minor: 6}) {
								continue
							}
							var a ebpf.Assembler
							a.Emit(random, ebpf.Mov64Reg(cR6, cR0), ebpf.And64Imm(cR6, m.mask), s.store(cR10, cR6, -8))
							if source == "overwritten" {
								a.Emit(ebpf.Mov64Imm(cR6, 0))
							}
							switch between {
							case "jumps":
								a.Emit(jumps...)
							case "a callback":
								a.Emit(ebpf.Mov64Imm(cR1, 1))
								a.LdFunc(cR2, "callback")
								a.Emit(ebpf.Mov64Imm(cR3, 0), ebpf.Mov64Imm(cR4, 0), ebpf.CallImm(ebpf.HelperLoop))
							}
							a.Emit(l.load(cR7, cR10, -8))
							switch use {
							case "another register read before":
								a.Emit(l.load(cR9, cR10, -8))
							case "another slot":
								a.Emit(l.store(cR10, cR7, -16))
							}
							a.Jump(ebpf.JgtImm(cR7, 7, 0), "end")
							switch use {
							case "the slot":
								a.Emit(l.load(cR9, cR10, -8))
							case "another slot":
								a.Emit(l.load(cR9, cR10, -16))
							case "the source":
								a.Emit(ebpf.Mov64Reg(cR9, cR6))
							}
							a.Emit(ebpf.LdMapValue(cR1, 0, 0), ebpf.Add64Reg(cR1, cR9), ebpf.LdxB(cR0, cR1, 0))
							a.Label("end")
							a.Emit(ebpf.Mov64Imm(cR0, 0), ebpf.Exit())
							entry := a.Len()
							if between == "a callback" {
								a.Label("callback")
								a.Emit(ebpf.Mov64Imm(cR0, 0), ebpf.Exit())
							}
							insns, err := a.Assemble()
							if err != nil {
								t.Fatal(err)
							}
							name := s.name + ", read as " + l.name + ", mask " + m.name + ", source " + source + ", " + between + " between, uses " + use
							t.Run(name, func(t *testing.T) {
								if between == "a callback" {
									slot := 0
									for _, in := range insns[:entry] {
										slot += in.Slots()
									}
									checkLoopValues(t, k, rel, name, insns, []int{0, slot}, val)
									return
								}
								cilCheck(t, k, rel, cilCase{helper: "spilllink", name: name, env: cilEnvNamed("sched_cls"), license: "GPL",
									maps: []MapSpec{val}, insns: insns})
							})
						}
					}
				}
			}
		}
	}
}
