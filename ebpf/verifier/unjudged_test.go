package verifier

import (
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestNotImplementedNamesInstruction checks that an unjudged program says
// where the walk stopped, by slot: the LD_IMM64 before it takes two.
func TestNotImplementedNamesInstruction(t *testing.T) {
	m := kptrMap()
	insns := build(t, func(a *ebpf.Assembler) {
		lookup(a, 0)
		a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
		a.Emit(ebpf.LdxDW(r1, r0, 8)) // a kptr
		a.Label("out")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	})
	slot := 0
	for _, in := range insns {
		if in == ebpf.LdxDW(r1, r0, 8) {
			break
		}
		slot += in.Slots()
	}
	_, err := Verify(&Program{Instructions: insns, Type: progs.TypeSchedCLS, GPL: true, Maps: []MapSpec{m}})
	want := "verifier: not implemented: struct task_struct without the kernel's BTF (insn " + strconv.Itoa(slot) + ")"
	if !errors.Is(err, ErrNotImplemented) || err.Error() != want {
		t.Errorf("got %v, want %q", err, want)
	}

	// What the walk never gets to has no instruction.
	_, err = Verify(&Program{Instructions: []ebpf.Instruction{ebpf.Mov64Imm(r0, 0), ebpf.Exit()}, Type: progs.TypeStructOps,
		Maps: []MapSpec{{Type: maps.TypeArray}}})
	if !errors.Is(err, ErrNotImplemented) || strings.Contains(err.Error(), "(insn") {
		t.Errorf("program type: got %v", err)
	}
}
