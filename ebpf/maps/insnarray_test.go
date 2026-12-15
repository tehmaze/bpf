package maps_test

import (
	"encoding/binary"
	"errors"
	"slices"
	"testing"

	"github.com/tehmaze/bpf/ebpf/maps"
)

func TestInsnArrayMap(t *testing.T) {
	a := maps.NewInsnArray(3, 5, 7)
	if a.Type() != maps.TypeInsnArray || a.MaxEntries() != 3 || a.KeySize() != 4 || a.ValueSize() != 16 {
		t.Fatalf("shape: %v %d %d %d", a.Type(), a.MaxEntries(), a.KeySize(), a.ValueSize())
	}
	if maps.TypeInsnArray.String() != "insn_array" {
		t.Errorf("name = %q", maps.TypeInsnArray)
	}
	key := []byte{1, 0, 0, 0}
	v := a.Lookup(key)
	if len(v) != 16 || binary.LittleEndian.Uint32(v) != 5 {
		t.Fatalf("Lookup = %x", v)
	}
	v[0] = 99 // a copy: the map is unchanged
	if s, _ := a.Slot(1); s != 5 {
		t.Errorf("Slot(1) = %d after writing to a lookup result", s)
	}
	nv := make([]byte, 16)
	binary.LittleEndian.PutUint32(nv, 9)
	if err := a.Update(key, nv, maps.UpdateAny); err != nil {
		t.Fatal(err)
	}
	if s, _ := a.Slot(1); s != 9 {
		t.Errorf("Slot(1) = %d, want 9", s)
	}
	nv[4] = 1 // xlated_off
	if err := a.Update(key, nv, maps.UpdateAny); !errors.Is(err, maps.ErrInvalidValue) {
		t.Errorf("Update with xlated_off: %v", err)
	}
	if err := a.Update(key, make([]byte, 16), maps.UpdateNoExist); !errors.Is(err, maps.ErrKeyExist) {
		t.Errorf("Update NoExist: %v", err)
	}
	if err := a.Update([]byte{7, 0, 0, 0}, make([]byte, 16), maps.UpdateAny); !errors.Is(err, maps.ErrFull) {
		t.Errorf("Update past the end: %v", err)
	}
	if err := a.Delete(key); !errors.Is(err, maps.ErrInvalidOperation) {
		t.Errorf("Delete: %v", err)
	}
	if a.Lookup([]byte{3, 0, 0, 0}) != nil || a.Lookup([]byte{1}) != nil {
		t.Error("Lookup of a bad key must be nil")
	}
	if !slices.Equal(a.Slots(), []uint32{3, 9, 7}) {
		t.Errorf("Slots = %v", a.Slots())
	}
}
