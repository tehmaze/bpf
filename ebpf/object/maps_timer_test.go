package object

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf/btf"
)

// TestTimerOffset checks that the struct bpf_timer is found by name and size,
// like the spin lock: a member of the value, at any depth, or a variable of a
// global data section.
func TestTimerOffset(t *testing.T) {
	ts := []btf.Type{{}}
	add := func(ty btf.Type) uint32 {
		ty.ID = uint32(len(ts))
		ts = append(ts, ty)
		return ty.ID
	}
	u64 := add(btf.Type{Kind: btf.KindInt, Name: "unsigned long long", Size: 8, Bits: 64})
	timer := add(btf.Type{Kind: btf.KindStruct, Name: "bpf_timer", Size: 16, Members: []btf.Member{{Name: "a", Type: u64}, {Name: "b", Type: u64, Offset: 64}}})
	other := add(btf.Type{Kind: btf.KindStruct, Name: "bpf_timer", Size: 8, Members: []btf.Member{{Name: "a", Type: u64}}})
	val := add(btf.Type{Kind: btf.KindStruct, Name: "val", Size: 24, Members: []btf.Member{{Name: "n", Type: u64}, {Name: "t", Type: timer, Offset: 64}}})
	wrapped := add(btf.Type{Kind: btf.KindStruct, Name: "wrapped", Size: 32, Members: []btf.Member{{Name: "n", Type: u64}, {Name: "in", Type: val, Offset: 64}}})
	wrongSize := add(btf.Type{Kind: btf.KindStruct, Name: "wrongsize", Size: 8, Members: []btf.Member{{Name: "t", Type: other}}})
	two := add(btf.Type{Kind: btf.KindStruct, Name: "two", Size: 32, Members: []btf.Member{{Name: "t1", Type: timer}, {Name: "t2", Type: timer, Offset: 128}}})
	b := &btf.Spec{Types: ts}
	tests := []struct {
		name    string
		value   uint32
		off     uint32
		ok      bool
		wantErr bool
	}{
		{"member", val, 8, true, false},
		{"nested", wrapped, 16, true, false},
		{"wrong size", wrongSize, 0, false, false},
		{"two", two, 0, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			off, ok, err := timerOffset(b, tt.value)
			if (err != nil) != tt.wantErr || ok != tt.ok || off != tt.off {
				t.Errorf("timerOffset = %d, %v, %v; want %d, %v, error %v", off, ok, err, tt.off, tt.ok, tt.wantErr)
			}
		})
	}
}
