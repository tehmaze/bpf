package verifier

import (
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestSpillLink compares a value read back from the stack, then uses a second
// copy as an offset. The comparison only counts for that copy while the two are
// linked.
func TestSpillLink(t *testing.T) {
	type access = func(dst, src ebpf.Register, off int16) ebpf.Instruction
	v612, v70, v71, v73 := bpf.KernelVersion{Major: 6, Minor: 12}, bpf.KernelVersion{Major: 7}, bpf.KernelVersion{Major: 7, Minor: 1}, bpf.KernelVersion{Major: 7, Minor: 3}
	for _, c := range []struct {
		name        string
		kernel      bpf.KernelVersion
		store, load access
		mask        int32
		jump        bool // a jump, where a state is stored, between store and load
		dead        bool // the stored register is overwritten
		ok          bool
	}{
		{"byte", v73, ebpf.StxB, ebpf.LdxB, 15, false, true, true},
		{"byte, after a jump, Linux 6.12", v612, ebpf.StxB, ebpf.LdxB, 15, true, true, true},
		{"byte, after a jump, Linux 7.0", v70, ebpf.StxB, ebpf.LdxB, 15, true, true, false},
		{"byte, after a jump, register not read again, Linux 7.0", v70, ebpf.StxB, ebpf.LdxB, 15, true, false, true},
		{"byte, after a jump, register not read again, Linux 7.1", v71, ebpf.StxB, ebpf.LdxB, 15, true, false, false},
		{"half word, after a jump", v73, ebpf.StxH, ebpf.LdxH, 15, true, true, false},
		{"word, after a jump, Linux 7.0", v70, ebpf.StxW, ebpf.LdxW, 15, true, true, true},
		{"double word, after a jump, Linux 7.0", v70, ebpf.StxDW, ebpf.LdxDW, 15, true, true, true},
		{"word of a double word, after a jump, Linux 7.0", v70, ebpf.StxDW, ebpf.LdxW, 15, true, true, false},
		{"word of a double word, after a jump, Linux 7.1", v71, ebpf.StxDW, ebpf.LdxW, 15, true, true, true},
		{"word of an unknown value", v73, ebpf.StxW, ebpf.LdxW, -1, false, true, false},
		{"double word, unknown value", v73, ebpf.StxDW, ebpf.LdxDW, -1, true, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			insns := build(t, func(a *ebpf.Assembler) {
				a.Emit(ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.Mov64Reg(r6, r0), ebpf.And64Imm(r6, c.mask), c.store(r10, r6, -8))
				if c.dead {
					a.Emit(ebpf.Mov64Imm(r6, 0))
				}
				if c.jump {
					a.Emit(ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.JeqImm(r0, 1, 0))
				}
				a.Emit(c.load(r7, r10, -8))
				a.Jump(ebpf.JgtImm(r7, 7, 0), "end")
				a.Emit(c.load(r9, r10, -8), ebpf.LdMapValue(r1, 5, 0), ebpf.Add64Reg(r1, r9), ebpf.LdxB(r0, r1, 0))
				a.Label("end")
				a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
			})
			_, err := Verify(&Program{Instructions: insns, Type: progs.TypeSocketFilter, Maps: testMaps(), GPL: true}, WithKernel(c.kernel))
			if (err == nil) != c.ok {
				t.Errorf("err = %v, want accepted %v", err, c.ok)
			}
		})
	}
}
