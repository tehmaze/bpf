package verifier

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// newVerified creates a VM for insns through ebpf.New, which passes maps
// without names or BTF, and returns the rejection and the reason why the
// program is unverified.
func newVerified(insns []ebpf.Instruction, m ...maps.Map) (rejected, unverified error) {
	vm, err := ebpf.New(insns, ebpf.WithProgramType(progs.TypeSchedCLS), ebpf.WithMaps(m...), ebpf.WithVerifier(New()))
	if err != nil {
		return err, nil
	}
	return nil, vm.Unverified()
}

// lookupZero looks up key 0 of map 0 and leaves by the label out when there
// is no value.
func lookupZero(a *ebpf.Assembler) {
	a.Emit(ebpf.StW(r10, -4, 0), ebpf.LdMapFD(r1, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4), ebpf.CallImm(1))
	a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
}

// TestCheckerDynptrOverData joins a path that holds data in a stack slot
// with one that holds a dynptr there. The read after the join is refused
// for the dynptr, whichever path the walk takes first.
func TestCheckerDynptrOverData(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		first, second, valid bool
	}{
		{"on neither path", false, false, true},
		{"on the first path", true, false, false},
		{"on the second path", false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			insns := build(t, func(a *ebpf.Assembler) {
				lookupZero(a)
				a.Emit(ebpf.Mov64Reg(r6, r0), ebpf.CallImm(7))
				for _, off := range []int16{-24, -20, -16, -12} {
					a.Emit(ebpf.StxW(r10, r0, off))
				}
				dynptr := func() {
					a.Emit(ebpf.Mov64Reg(r1, r6), ebpf.Mov64Imm(r2, 8), ebpf.Mov64Imm(r3, 0),
						ebpf.Mov64Reg(r4, r10), ebpf.Add64Imm(r4, -24), ebpf.CallImm(197))
				}
				a.Jump(ebpf.JeqImm(r0, 0, 0), "second")
				if tc.first {
					dynptr()
				}
				a.Jump(ebpf.JA(0), "join")
				a.Label("second")
				if tc.second {
					dynptr()
				}
				a.Label("join")
				a.Emit(ebpf.LdxW(r0, r10, -24))
				a.Label("out")
				a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
			})
			rejected, unverified := newVerified(insns, maps.NewArray(16, 1))
			if unverified != nil {
				t.Fatalf("not verified: %v", unverified)
			}
			if (rejected == nil) != tc.valid {
				t.Errorf("rejected: %v, want valid %v", rejected, tc.valid)
			}
		})
	}
}
