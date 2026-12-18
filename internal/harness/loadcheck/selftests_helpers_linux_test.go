//go:build linux

package loadcheck_test

import (
	"encoding/binary"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/internal/harness/selftests"
	"github.com/tehmaze/bpf/internal/testelf"
)

func TestSectionFlags(t *testing.T) {
	tests := []struct {
		section string
		want    uint32
	}{
		{"socket", 0},
		{"syscall", selftests.FlagSleepable},
		{"?syscall", selftests.FlagSleepable},
		{"lsm.s/bpf", selftests.FlagSleepable},
		{"uprobe.s/foo", selftests.FlagSleepable},
		{"xdp.frags", selftests.FlagXDPHasFrags},
		{"xdp", 0},
		{"tc", 0},
	}
	for _, tt := range tests {
		if got := sectionFlags(tt.section); got != tt.want {
			t.Errorf("sectionFlags(%q) = %#x, want %#x", tt.section, got, tt.want)
		}
	}
}

// compact keeps the maps a program loads, including those that only a
// subprogram refers to, and renumbers the loads.
func TestCompact(t *testing.T) {
	c := &selftests.Case{
		Maps: []testelf.MapDef{{Name: "a", Type: 2}, {Name: "b", Type: 2}, {Name: "c", Type: 4}},
		Used: []int{2},
		Insns: []ebpf.Instruction{
			ebpf.LdMapFD(ebpf.R1, 2),
			ebpf.LdMapValue(ebpf.R2, 0, 8),
			ebpf.Exit(),
		},
	}
	insns, specs, orig := compact(c)
	if len(specs) != 2 || orig[0] != 0 || orig[1] != 2 {
		t.Fatalf("specs %v, orig %v", specs, orig)
	}
	if specs[1].KeySize != 4 || specs[1].ValueSize != 4 || specs[1].MaxEntries == 0 {
		t.Errorf("perf event array was not completed: %+v", specs[1])
	}
	if insns[0].Imm != 1 || insns[0].Imm64&0xffffffff != 1 {
		t.Errorf("map 2 is index %d / %#x, want 1", insns[0].Imm, insns[0].Imm64)
	}
	if insns[1].Imm != 0 {
		t.Errorf("map 0 is index %d, want 0", insns[1].Imm)
	}
	if c.Insns[0].Imm != 2 {
		t.Error("compact modified the case")
	}
}

func TestMapSpecJumpTable(t *testing.T) {
	d := testelf.MapDef{Name: ".jumptables", Type: 36, KeySize: 4, ValueSize: 16, MaxEntries: 2, ReadOnly: true, JumpTable: []uint32{3, 5}}
	spec := mapSpec(d, nil, nil)
	if !spec.Freeze || len(spec.Elems) != 2 {
		t.Fatalf("freeze %v, %d elems", spec.Freeze, len(spec.Elems))
	}
	for i, want := range []uint32{3, 5} {
		v := spec.Elems[i]
		if len(v) != 16 || binary.NativeEndian.Uint32(v) != want || binary.NativeEndian.Uint32(v[4:]) != 0 {
			t.Errorf("elem %d = %x, want orig_off %d and zeros", i, v, want)
		}
	}
}

func TestMapSpecGlobalData(t *testing.T) {
	d := testelf.MapDef{Name: ".rodata", Type: 2, KeySize: 4, ValueSize: 8, MaxEntries: 1, Internal: true, ReadOnly: true, Init: []byte{1, 2, 3, 4, 5, 6, 7, 8}}
	spec := mapSpec(d, nil, nil)
	if !spec.Freeze || len(spec.Init) != 8 {
		t.Errorf("freeze %v, init %v", spec.Freeze, spec.Init)
	}
	d.ReadOnly = false
	if mapSpec(d, nil, nil).Freeze {
		t.Error("a writable section was frozen")
	}
}
