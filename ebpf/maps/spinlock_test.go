package maps

import (
	"bytes"
	"errors"
	"testing"
)

// lockedMaps returns one of each map type that takes a spin lock at offset 0
// of an 8-byte value, with key 0 present.
func lockedMaps(t *testing.T) map[string]Map {
	t.Helper()
	key := []byte{0, 0, 0, 0}
	h := NewHash(4, 8, 4, WithSpinLock(0))
	if err := h.Update(key, make([]byte, 8), UpdateAny); err != nil {
		t.Fatal(err)
	}
	c := NewCgroupStorage(CgroupStorageKeySize, 8, WithCgroupSpinLock(0))
	c.Attach(0, 0)
	return map[string]Map{
		"array":          NewArray(8, 2, WithSpinLock(0)),
		"hash":           h,
		"cgroup storage": c,
	}
}

func keyFor(m Map) []byte { return make([]byte, m.KeySize()) }

func TestUpdateKeepsLockWord(t *testing.T) {
	for name, m := range lockedMaps(t) {
		t.Run(name, func(t *testing.T) {
			key := keyFor(m)
			live := m.Lookup(key)
			live[0] = 1 // a program holds the lock
			if err := m.Update(key, []byte{1, 0, 0, 0, 9, 0, 0, 0}, UpdateAny); err != nil {
				t.Fatal(err)
			}
			if want := []byte{1, 0, 0, 0, 9, 0, 0, 0}; !bytes.Equal(live, want) {
				t.Errorf("live value = %v, want %v", live, want)
			}
			live[0] = 0
			if err := m.Update(key, []byte{1, 0, 0, 0, 5, 0, 0, 0}, UpdateAny); err != nil {
				t.Fatal(err)
			}
			if want := []byte{0, 0, 0, 0, 5, 0, 0, 0}; !bytes.Equal(live, want) {
				t.Errorf("a lock word of 1 was stored: %v, want %v", live, want)
			}
		})
	}
}

func TestUpdateFlagLock(t *testing.T) {
	for name, m := range lockedMaps(t) {
		t.Run(name, func(t *testing.T) {
			key := keyFor(m)
			val := []byte{0, 0, 0, 0, 3, 0, 0, 0}
			for _, f := range []uint64{UpdateAny, UpdateExist} {
				if err := m.Update(key, val, f|FlagLock); err != nil {
					t.Errorf("flags %#x|BPF_F_LOCK: %v", f, err)
				}
			}
			if err := m.Update(key, val, UpdateNoExist|FlagLock); name == "cgroup storage" {
				if !errors.Is(err, ErrInvalidFlags) {
					t.Errorf("BPF_NOEXIST|BPF_F_LOCK: %v, want ErrInvalidFlags", err)
				}
			} else if !errors.Is(err, ErrKeyExist) {
				t.Errorf("BPF_NOEXIST|BPF_F_LOCK on a present key: %v, want ErrKeyExist", err)
			}
			if err := m.Update(key, val, 8|FlagLock); !errors.Is(err, ErrInvalidFlags) {
				t.Errorf("flag 8: %v, want ErrInvalidFlags", err)
			}
		})
	}
}

func TestUpdateFlagLockWithoutLock(t *testing.T) {
	cg := NewCgroupStorage(CgroupStorageKeySize, 8)
	cg.Attach(0, 0)
	ms := map[string]Map{
		"array":          NewArray(8, 1),
		"hash":           NewHash(4, 8, 1),
		"cgroup storage": cg,
	}
	for name, m := range ms {
		t.Run(name, func(t *testing.T) {
			err := m.Update(keyFor(m), make([]byte, 8), FlagLock)
			if !errors.Is(err, ErrInvalidFlags) {
				t.Errorf("BPF_F_LOCK update: %v, want ErrInvalidFlags", err)
			}
			if _, err := LookupElem(m, keyFor(m), FlagLock); !errors.Is(err, ErrInvalidFlags) {
				t.Errorf("BPF_F_LOCK lookup: %v, want ErrInvalidFlags", err)
			}
		})
	}
}

func TestHashNewEntryHasZeroLock(t *testing.T) {
	h := NewHash(4, 8, 2, WithSpinLock(4))
	key := []byte{1, 0, 0, 0}
	if err := h.Update(key, []byte{1, 0, 0, 0, 1, 0, 0, 0}, UpdateAny); err != nil {
		t.Fatal(err)
	}
	if want := []byte{1, 0, 0, 0, 0, 0, 0, 0}; !bytes.Equal(h.Lookup(key), want) {
		t.Errorf("new entry = %v, want the lock word zero: %v", h.Lookup(key), want)
	}
}

func TestLookupElem(t *testing.T) {
	for name, m := range lockedMaps(t) {
		t.Run(name, func(t *testing.T) {
			key := keyFor(m)
			live := m.Lookup(key)
			live[0], live[4] = 1, 6
			for _, f := range []uint64{0, FlagLock} {
				got, err := LookupElem(m, key, f)
				if err != nil {
					t.Fatalf("flags %d: %v", f, err)
				}
				if want := []byte{0, 0, 0, 0, 6, 0, 0, 0}; !bytes.Equal(got, want) {
					t.Errorf("flags %d: %v, want %v", f, got, want)
				}
				got[4] = 99
				if live[4] != 6 {
					t.Errorf("flags %d: the result aliases the storage", f)
				}
			}
			if live[0] != 1 {
				t.Errorf("Lookup lost the lock word: %v", live)
			}
			if _, err := LookupElem(m, key, 8); !errors.Is(err, ErrInvalidFlags) {
				t.Errorf("flag 8: %v, want ErrInvalidFlags", err)
			}
		})
	}
	a := NewArray(8, 1)
	if _, err := LookupElem(a, []byte{5, 0, 0, 0}, 0); !errors.Is(err, ErrKeyNotExist) {
		t.Errorf("out of range: %v, want ErrKeyNotExist", err)
	}
}

func TestNewSpinLock(t *testing.T) {
	tests := []struct {
		name string
		spec Spec
		ok   bool
		want error
	}{
		{"array", Spec{Type: TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1, HasSpinLock: true, SpinLockOff: 4}, true, nil},
		{"hash", Spec{Type: TypeHash, KeySize: 4, ValueSize: 8, MaxEntries: 1, HasSpinLock: true}, true, nil},
		{"cgroup storage", Spec{Type: TypeCgroupStorage, KeySize: 16, ValueSize: 8, HasSpinLock: true}, true, nil},
		{"unaligned", Spec{Type: TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1, HasSpinLock: true, SpinLockOff: 2}, false, ErrInvalidSpec},
		{"out of range", Spec{Type: TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1, HasSpinLock: true, SpinLockOff: 8}, false, ErrInvalidSpec},
		{"partly out of range", Spec{Type: TypeArray, KeySize: 4, ValueSize: 6, MaxEntries: 1, HasSpinLock: true, SpinLockOff: 4}, false, ErrInvalidSpec},
		{"per-CPU array", Spec{Type: TypePerCPUArray, KeySize: 4, ValueSize: 8, MaxEntries: 1, HasSpinLock: true}, false, ErrNotSupported},
		{"LRU hash", Spec{Type: TypeLRUHash, KeySize: 4, ValueSize: 8, MaxEntries: 1, HasSpinLock: true}, false, ErrNotSupported},
		{"per-CPU cgroup storage", Spec{Type: TypePerCPUCgroupStorage, KeySize: 16, ValueSize: 8, HasSpinLock: true}, false, ErrNotSupported},
		{"offset ignored without the flag", Spec{Type: TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1, SpinLockOff: 3}, true, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := New(tt.spec)
			if tt.ok {
				if err != nil {
					t.Fatal(err)
				}
				if off, has := m.(spinLocker).SpinLock(); has != tt.spec.HasSpinLock || (has && off != tt.spec.SpinLockOff) {
					t.Errorf("SpinLock() = %d, %v", off, has)
				}
				return
			}
			if !errors.Is(err, tt.want) {
				t.Errorf("error %v, want %v", err, tt.want)
			}
		})
	}
}
