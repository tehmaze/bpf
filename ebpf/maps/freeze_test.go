package maps

import (
	"errors"
	"testing"
)

func TestArrayFreeze(t *testing.T) {
	if a := NewArray(4, 1); !errors.Is(a.Freeze(), ErrInvalidOperation) || a.Frozen() || a.Set(0, make([]byte, 4)) != nil {
		t.Error("an array that programs can write was frozen")
	}
	m, err := New(Spec{Type: TypeArray, KeySize: 4, ValueSize: 4, MaxEntries: 1, Flags: FlagRdonlyProg})
	if err != nil {
		t.Fatal(err)
	}
	a := m.(*Array)
	if err := a.Set(0, []byte{1, 2, 3, 4}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := a.Freeze(); err != nil {
			t.Fatal(err)
		}
	}
	err = a.Set(0, []byte{5, 6, 7, 8})
	if !errors.Is(err, ErrFrozen) || Errno(err) != 1 {
		t.Errorf("update after the freeze: %v, errno %d", err, Errno(err))
	}
	if !a.Frozen() || string(a.Get(0)) != "\x01\x02\x03\x04" {
		t.Errorf("frozen %v, value %x", a.Frozen(), a.Get(0))
	}
}
