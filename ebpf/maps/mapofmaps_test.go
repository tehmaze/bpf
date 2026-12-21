package maps

import (
	"encoding/binary"
	"errors"
	"slices"
	"testing"
)

func u32(n uint32) []byte { return binary.LittleEndian.AppendUint32(nil, n) }

var arrayTemplate = Spec{Type: TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 2}

func TestMapOfMapsNew(t *testing.T) {
	tests := []struct {
		name string
		spec Spec
		want error
	}{
		{"array", Spec{Type: TypeArrayOfMaps, KeySize: 4, ValueSize: 4, MaxEntries: 2, Inner: &arrayTemplate}, nil},
		{"hash", Spec{Type: TypeHashOfMaps, KeySize: 8, ValueSize: 4, MaxEntries: 2, Inner: &arrayTemplate}, nil},
		{"no template", Spec{Type: TypeArrayOfMaps, KeySize: 4, ValueSize: 4, MaxEntries: 2}, ErrInvalidSpec},
		{"nested", Spec{Type: TypeArrayOfMaps, KeySize: 4, ValueSize: 4, MaxEntries: 2,
			Inner: &Spec{Type: TypeHashOfMaps, KeySize: 4, ValueSize: 4, MaxEntries: 1, Inner: &arrayTemplate}}, ErrInvalidSpec},
		{"bad template", Spec{Type: TypeArrayOfMaps, KeySize: 4, ValueSize: 4, MaxEntries: 2,
			Inner: &Spec{Type: TypeArray, KeySize: 8, ValueSize: 4, MaxEntries: 1}}, ErrInvalidSpec},
		{"array key 8", Spec{Type: TypeArrayOfMaps, KeySize: 8, ValueSize: 4, MaxEntries: 2, Inner: &arrayTemplate}, ErrInvalidSpec},
		{"value 8", Spec{Type: TypeHashOfMaps, KeySize: 4, ValueSize: 8, MaxEntries: 2, Inner: &arrayTemplate}, ErrInvalidSpec},
		{"no entries", Spec{Type: TypeHashOfMaps, KeySize: 4, ValueSize: 4, Inner: &arrayTemplate}, ErrInvalidSpec},
		{"hash key 0", Spec{Type: TypeHashOfMaps, ValueSize: 4, MaxEntries: 1, Inner: &arrayTemplate}, ErrInvalidSpec},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := New(tt.spec)
			if !errors.Is(err, tt.want) {
				t.Fatalf("New: %v, want %v", err, tt.want)
			}
			if err != nil {
				if m != nil {
					t.Errorf("New returned a map with an error: %v", m)
				}
				return
			}
			if m.Type() != tt.spec.Type || m.ValueSize() != 4 {
				t.Errorf("type %v value size %d", m.Type(), m.ValueSize())
			}
		})
	}
}

func TestMapOfMapsArray(t *testing.T) {
	outer, err := NewArrayOfMaps(arrayTemplate, 3, 0)
	if err != nil {
		t.Fatal(err)
	}
	a, b := NewArray(8, 2), NewArray(8, 2)
	if outer.Lookup(u32(0)) != nil || outer.Get(u32(0)) != nil {
		t.Error("an empty slot has a map")
	}
	steps := []struct {
		name string
		err  error
		want error
	}{
		{"set 0", outer.Set(u32(0), a), nil},
		{"set 2", outer.Set(u32(2), b), nil},
		{"out of range", outer.Set(u32(3), a), ErrFull},
		{"noexist", outer.Put(u32(1), a, UpdateNoExist), ErrInvalidFlags},
		{"exist", outer.Put(u32(1), a, UpdateExist), ErrInvalidFlags},
		{"any", outer.Put(u32(1), a, UpdateAny), nil},
		{"wrong type", outer.Set(u32(0), NewHash(4, 8, 2)), ErrMapMismatch},
		{"wrong value size", outer.Set(u32(0), NewArray(4, 2)), ErrMapMismatch},
		{"wrong capacity", outer.Set(u32(0), NewArray(8, 3)), ErrMapMismatch},
		{"bad flags", outer.Put(u32(0), a, 3), ErrInvalidFlags},
		{"bad key", outer.Set([]byte{0}, a), ErrInvalidKey},
		{"delete 1", outer.Delete(u32(1)), nil},
		{"delete empty", outer.Delete(u32(1)), ErrKeyNotExist},
		{"delete out of range", outer.Delete(u32(3)), ErrFull},
	}
	for _, s := range steps {
		if !errors.Is(s.err, s.want) {
			t.Errorf("%s: %v, want %v", s.name, s.err, s.want)
		}
	}
	if outer.Get(u32(0)) != Map(a) || outer.Get(u32(2)) != Map(b) {
		t.Error("Get does not return the stored maps")
	}
	ida, idb := binary.LittleEndian.Uint32(outer.Lookup(u32(0))), binary.LittleEndian.Uint32(outer.Lookup(u32(2)))
	if ida == 0 || idb == 0 || ida == idb || ID(a) != ida || ByID(idb) != Map(b) {
		t.Errorf("ids %d %d", ida, idb)
	}
	// Raw update by ID moves a map to another slot.
	if err := outer.Update(u32(1), u32(ida), UpdateAny); err != nil || outer.Get(u32(1)) != Map(a) {
		t.Errorf("update by id: %v", err)
	}
	if err := outer.Update(u32(1), u32(9999), UpdateAny); !errors.Is(err, ErrNoSuchMap) || Errno(err) != eBADF {
		t.Errorf("update by unknown id: %v", err)
	}
	if err := outer.Update(u32(1), []byte{1}, UpdateAny); !errors.Is(err, ErrInvalidValue) {
		t.Errorf("update with short value: %v", err)
	}
	// NextKey walks every slot, empty or not.
	var walk []uint32
	for k, err := outer.NextKey(nil); err == nil; k, err = outer.NextKey(k) {
		walk = append(walk, binary.LittleEndian.Uint32(k))
	}
	if !slices.Equal(walk, []uint32{0, 1, 2}) {
		t.Errorf("walk = %v", walk)
	}
	if k, err := outer.NextKey(u32(77)); err != nil || binary.LittleEndian.Uint32(k) != 0 {
		t.Errorf("NextKey of an out of range key = %v, %v", k, err)
	}
	// The map stays alive in the registry only while it is held.
	for _, i := range []uint32{0, 1} {
		_ = outer.Delete(u32(i))
	}
	if ID(a) != 0 {
		t.Error("a released map keeps its ID")
	}
}

func TestMapOfMapsHash(t *testing.T) {
	tmpl := Spec{Type: TypeHash, KeySize: 4, ValueSize: 4, MaxEntries: 8}
	outer, err := NewHashOfMaps(2, tmpl, 2, 0)
	if err != nil {
		t.Fatal(err)
	}
	a, b := NewHash(4, 4, 8), NewHash(4, 4, 8)
	k := func(n byte) []byte { return []byte{n, 0} }
	steps := []struct {
		name string
		err  error
		want error
	}{
		{"exist on absent", outer.Put(k(2), a, UpdateExist), ErrKeyNotExist},
		{"set 2", outer.Set(k(2), a), nil},
		{"set 1", outer.Set(k(1), b), nil},
		{"full", outer.Set(k(3), a), ErrFull},
		{"noexist", outer.Put(k(2), b, UpdateNoExist), ErrKeyExist},
		{"replace", outer.Put(k(2), b, UpdateExist), nil},
		{"mismatch", outer.Set(k(1), NewHash(4, 8, 8)), ErrMapMismatch},
		{"delete absent", outer.Delete(k(9)), ErrKeyNotExist},
	}
	for _, s := range steps {
		if !errors.Is(s.err, s.want) {
			t.Errorf("%s: %v, want %v", s.name, s.err, s.want)
		}
	}
	if ID(a) != 0 {
		t.Error("the replaced map keeps its ID")
	}
	var walk [][]byte
	for k, err := outer.NextKey(nil); err == nil; k, err = outer.NextKey(k) {
		walk = append(walk, k)
	}
	if len(walk) != 2 || walk[0][0] != 1 || walk[1][0] != 2 {
		t.Errorf("walk = %v", walk)
	}
	if k, _ := outer.NextKey(k(7)); k[0] != 1 {
		t.Errorf("NextKey of an absent key = %v, want the first", k)
	}
	n := 0
	for range outer.All() {
		n++
	}
	if n != 2 {
		t.Errorf("All yielded %d maps", n)
	}
}

func TestMapOfMapsInnerMapFlag(t *testing.T) {
	tmpl := arrayTemplate
	tmpl.Flags = FlagInnerMap
	if _, err := NewArrayOfMaps(arrayTemplate, 1, FlagInnerMap); !errors.Is(err, ErrInvalidSpec) {
		t.Errorf("the flag on the map of maps: %v", err)
	}
	if _, err := NewArrayOfMaps(Spec{Type: TypeProgArray, KeySize: 4, ValueSize: 4, MaxEntries: 1}, 1, 0); !errors.Is(err, ErrInvalidSpec) {
		t.Errorf("a program array template: %v", err)
	}
	outer, err := NewArrayOfMaps(tmpl, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	bigger := tmpl
	bigger.MaxEntries = 100
	inner, err := New(bigger)
	if err != nil {
		t.Fatal(err)
	}
	if err := outer.Set(u32(0), inner); err != nil {
		t.Errorf("another capacity with the inner map flag: %v", err)
	}
	if err := outer.Set(u32(0), NewArray(8, 2)); !errors.Is(err, ErrMapMismatch) {
		t.Errorf("an inner map without the flag: %v", err)
	}
	if err := outer.Set(u32(0), NewArray(16, 2)); !errors.Is(err, ErrMapMismatch) {
		t.Errorf("another value size: %v", err)
	}
}
