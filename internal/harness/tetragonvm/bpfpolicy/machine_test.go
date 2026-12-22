package bpfpolicy

import (
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/object"
)

// TestRewriteFuncInfo checks that the func_info of a program follows a rewrite
// that drops its last subprogram, with the offsets counted in slots, and stays
// as it is after a rewrite that keeps the length.
func TestRewriteFuncInfo(t *testing.T) {
	// The main program takes 3 slots in 2 instructions, each subprogram 2.
	insns := []ebpf.Instruction{
		ebpf.LdImm64(ebpf.R0, 1), ebpf.Exit(),
		ebpf.Mov64Imm(ebpf.R0, 2), ebpf.Exit(),
		ebpf.Mov64Imm(ebpf.R0, 3), ebpf.Exit(),
	}
	info := []btf.FuncInfo{{InsnOff: 0, TypeID: 1}, {InsnOff: 3, TypeID: 2}, {InsnOff: 5, TypeID: 3}}
	for _, tc := range []struct{ keep, want int }{{6, 3}, {4, 2}, {2, 1}} {
		p := &object.Program{Instructions: insns, FuncInfo: info, Subprograms: []string{"a", "b"}}
		m := &Machine{rewrite: func(_ string, in []ebpf.Instruction) ([]ebpf.Instruction, error) { return in[:tc.keep], nil }}
		if err := m.rewriteObject(&object.Collection{Programs: []*object.Program{p}}); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(p.FuncInfo, info[:tc.want]) || len(p.Instructions) != tc.keep {
			t.Errorf("%d instructions kept: func_info %v, want %v", tc.keep, p.FuncInfo, info[:tc.want])
		}
	}
}

// TestNeedFeatures checks that a hook does not load in a machine whose
// programs lack a feature it needs: they would skip the code for it.
func TestNeedFeatures(t *testing.T) {
	m := &Machine{features: 0b101}
	if err := m.needFeatures(0b100); err != nil {
		t.Error(err)
	}
	if err := m.LoadAt(0, &Hook{Features: 0b110}); err == nil || !strings.Contains(err.Error(), "0x2") {
		t.Errorf("a hook with a feature the machine lacks: %v", err)
	}
}
