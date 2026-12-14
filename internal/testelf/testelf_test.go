package testelf

import (
	"path/filepath"
	"reflect"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
)

const xdpDir = "../../ebpf/testdata/xdp"

func slots(p []ebpf.Instruction) int {
	n := 0
	for _, i := range p {
		n += i.Slots()
	}
	return n
}

// mapRefs returns the Imm of every LD_IMM64 that references a map, in order.
func mapRefs(p []ebpf.Instruction) []int32 {
	var out []int32
	for _, i := range p {
		if i.Op == ebpf.OpLdImm64 && i.Src == ebpf.PseudoMapFD {
			out = append(out, i.Imm)
		}
	}
	return out
}

func TestLoadFixtures(t *testing.T) {
	tests := []struct {
		file  string
		maps  []MapDef
		slots map[string]int // from llvm-objdump -dr (section size / 8)
		refs  map[string][]int32
	}{
		{
			file:  "protocount.o",
			maps:  []MapDef{{"counts", 2, 4, 8, 4, 0}},
			slots: map[string]int{"prog": 60},
			refs:  map[string][]int32{"prog": {0}},
		},
		{
			file:  "ipbytes.o",
			maps:  []MapDef{{"bytes_by_src", 1, 4, 8, 64, 0}},
			slots: map[string]int{"prog": 67},
			refs:  map[string][]int32{"prog": {0, 0, 0}},
		},
		{
			file:  "dispatch.o",
			maps:  []MapDef{{"jmp", 3, 4, 4, 4, 0}, {"slots", 2, 4, 8, 4, 0}},
			slots: map[string]int{"prog": 59, "tcp": 12, "udp": 12, "other": 12},
			refs: map[string][]int32{
				"prog":  {0, 1},
				"tcp":   {1},
				"udp":   {1},
				"other": {1},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.file, func(t *testing.T) {
			obj, err := Load(filepath.Join(xdpDir, tc.file))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(obj.Maps, tc.maps) {
				t.Errorf("maps = %+v, want %+v", obj.Maps, tc.maps)
			}
			if len(obj.Programs) != len(tc.slots) {
				t.Errorf("got %d programs, want %d", len(obj.Programs), len(tc.slots))
			}
			for name, want := range tc.slots {
				p, ok := obj.Programs[name]
				if !ok {
					t.Errorf("missing program %q", name)
					continue
				}
				if got := slots(p); got != want {
					t.Errorf("%s: %d slots, want %d", name, got, want)
				}
				if got := mapRefs(p); !reflect.DeepEqual(got, tc.refs[name]) {
					t.Errorf("%s: map refs %v, want %v", name, got, tc.refs[name])
				}
			}
		})
	}
}

func TestLoadErrors(t *testing.T) {
	if _, err := Load(filepath.Join(xdpDir, "does-not-exist.o")); err == nil {
		t.Error("missing file: want error")
	}
	// Not an ELF file.
	if _, err := Load("testelf.go"); err == nil {
		t.Error("non-ELF: want error")
	}
}
