package tetragondiff

import (
	"slices"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
)

func TestLegacyHelpers(t *testing.T) {
	prog := []ebpf.Instruction{
		ebpf.CallImm(ebpf.HelperProbeReadKernel),
		ebpf.CallImm(ebpf.HelperProbeReadUser),
		ebpf.CallImm(ebpf.HelperProbeReadKernelStr),
		ebpf.CallImm(ebpf.HelperProbeReadUserStr),
		ebpf.CallImm(ebpf.HelperMapLookupElem),
		ebpf.Mov64Imm(ebpf.R0, ebpf.HelperProbeReadKernel), // not a call
		ebpf.Exit(),
	}
	old := slices.Clone(prog)
	want := []int32{ebpf.HelperProbeRead, ebpf.HelperProbeRead, ebpf.HelperProbeReadStr, ebpf.HelperProbeReadStr, ebpf.HelperMapLookupElem}
	got := LegacyHelpers(bpf.KernelVersion{Major: 5, Minor: 4}, prog)
	for i, w := range want {
		if got[i].Imm != w {
			t.Errorf("instruction %d calls helper %d, want %d", i, got[i].Imm, w)
		}
	}
	if got[5].Imm != ebpf.HelperProbeReadKernel {
		t.Error("a move of the number was rewritten")
	}
	if !slices.Equal(prog, old) {
		t.Error("the input was changed")
	}
	for _, kv := range []bpf.KernelVersion{{}, {Major: 5, Minor: 5}, {Major: 6, Minor: 1}} {
		if g := LegacyHelpers(kv, prog); !slices.Equal(g, prog) {
			t.Errorf("kernel %v got the helpers rewritten", kv)
		}
	}
}

func TestPoisonWeakKfunc(t *testing.T) {
	for kv, want := range map[bpf.KernelVersion]bool{
		{Major: 5, Minor: 4}: true, {Major: 5, Minor: 15}: true, {Major: 6, Minor: 0}: true,
		{Major: 6, Minor: 1}: false, {Major: 7, Minor: 0}: false, {}: false,
	} {
		if got := PoisonWeakKfunc(kv); got != want {
			t.Errorf("kernel %v: %v, want %v", kv, got, want)
		}
	}
}
