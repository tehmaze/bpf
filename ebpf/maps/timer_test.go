package maps

import (
	"bytes"
	"errors"
	"testing"
)

// timerValue is 32 bytes: a spin lock at 0, a counter at 8, the timer at 16.
func timerMaps() map[string]Map {
	return map[string]Map{
		"array": NewArray(32, 2, WithTimer(16)),
		"hash":  NewHash(4, 32, 2, WithTimer(16)),
		"lru":   NewLRUHash(4, 32, 2, 0, 1, WithTimer(16)),
	}
}

func TestTimerFieldIsLeftAlone(t *testing.T) {
	for name, m := range timerMaps() {
		t.Run(name, func(t *testing.T) {
			key := []byte{1, 0, 0, 0}
			v := bytes.Repeat([]byte{1}, 32)
			if err := m.Update(key, v, UpdateAny); err != nil {
				t.Fatal(err)
			}
			stored := m.Lookup(key)
			if !bytes.Equal(stored[:16], v[:16]) {
				t.Errorf("bytes before the timer = %v", stored[:16])
			}
			if !bytes.Equal(stored[16:], make([]byte, 16)) {
				t.Errorf("a new element has timer bytes %v, want zero", stored[16:])
			}
			// A program's bytes in the timer field survive an update, and
			// the user-space lookup clears them.
			stored[20] = 0xaa
			if err := m.Update(key, bytes.Repeat([]byte{2}, 32), UpdateAny); err != nil {
				t.Fatal(err)
			}
			if stored[20] != 0xaa || stored[0] != 2 {
				t.Errorf("after update: %v", stored)
			}
			got, err := LookupElem(m, key, 0)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got[16:], make([]byte, 16)) || got[0] != 2 {
				t.Errorf("LookupElem = %v, want the timer bytes zeroed", got)
			}
		})
	}
}

func TestTimerAndSpinLockTogether(t *testing.T) {
	h := NewHash(4, 32, 2, WithTimer(16), WithSpinLock(4))
	key := []byte{1, 0, 0, 0}
	if err := h.Update(key, make([]byte, 32), UpdateAny); err != nil {
		t.Fatal(err)
	}
	v := h.Lookup(key)
	v[4], v[16] = 1, 1
	if err := h.Update(key, bytes.Repeat([]byte{9}, 32), UpdateAny); err != nil {
		t.Fatal(err)
	}
	want := bytes.Repeat([]byte{9}, 32)
	clear(want[4:8])
	clear(want[16:32])
	want[4], want[16] = 1, 1
	if !bytes.Equal(v, want) {
		t.Errorf("value = %v, want %v", v, want)
	}
}

func TestTimerKeyOf(t *testing.T) {
	for name, m := range timerMaps() {
		t.Run(name, func(t *testing.T) {
			tm := m.(TimerMap)
			if off, ok := tm.Timer(); !ok || off != 16 {
				t.Errorf("Timer = %d, %v", off, ok)
			}
			keys := [][]byte{{0, 0, 0, 0}, {1, 0, 0, 0}}
			for _, k := range keys {
				if err := m.Update(k, make([]byte, 32), UpdateAny); err != nil {
					t.Fatal(err)
				}
			}
			for _, k := range keys {
				got, ok := tm.KeyOf(m.Lookup(k))
				if !ok || !bytes.Equal(got, k) {
					t.Errorf("KeyOf(value of %v) = %v, %v", k, got, ok)
				}
			}
			if _, ok := tm.KeyOf(make([]byte, 32)); ok {
				t.Error("KeyOf found the key of storage the map does not own")
			}
			if _, ok := tm.KeyOf(nil); ok {
				t.Error("KeyOf found a key for nothing")
			}
		})
	}
}

// TestTimerRelease checks which operations tell the watchers that an element
// goes away, as the kernel cancels its timer.
func TestTimerRelease(t *testing.T) {
	k0, k1, k2 := []byte{0, 0, 0, 0}, []byte{1, 0, 0, 0}, []byte{2, 0, 0, 0}
	v := make([]byte, 32)
	tests := []struct {
		name string
		mk   func() Map
		do   func(Map) error
		want bool
	}{
		{"hash delete", func() Map { return NewHash(4, 32, 2, WithTimer(16)) }, func(m Map) error { return m.Delete(k0) }, true},
		{"hash update", func() Map { return NewHash(4, 32, 2, WithTimer(16)) }, func(m Map) error { return m.Update(k0, v, UpdateAny) }, true},
		{"hash update with BPF_F_LOCK", func() Map { return NewHash(4, 32, 2, WithTimer(16), WithSpinLock(0)) }, func(m Map) error { return m.Update(k0, v, FlagLock) }, false},
		{"hash update of another key", func() Map { return NewHash(4, 32, 2, WithTimer(16)) }, func(m Map) error { return m.Update(k1, v, UpdateAny) }, false},
		{"hash failed update", func() Map { return NewHash(4, 32, 2, WithTimer(16)) }, func(m Map) error { return m.Update(k0, v, UpdateNoExist) }, false},
		{"lru delete", func() Map { return NewLRUHash(4, 32, 2, 0, 1, WithTimer(16)) }, func(m Map) error { return m.Delete(k0) }, true},
		{"lru update", func() Map { return NewLRUHash(4, 32, 2, 0, 1, WithTimer(16)) }, func(m Map) error { return m.Update(k0, v, UpdateAny) }, true},
		{"lru eviction", func() Map { return NewLRUHash(4, 32, 1, 0, 1, WithTimer(16)) }, func(m Map) error { return m.Update(k2, v, UpdateAny) }, true},
		{"array update", func() Map { return NewArray(32, 2, WithTimer(16)) }, func(m Map) error { return m.Update(k0, v, UpdateAny) }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := tt.mk()
			if err := m.Update(k0, v, UpdateAny); err != nil {
				t.Fatal(err)
			}
			stored := m.Lookup(k0)
			var got [][]byte
			stop := m.(TimerMap).WatchRelease(func(value []byte) { got = append(got, value) })
			if err := tt.do(m); err != nil && !errors.Is(err, ErrKeyExist) {
				t.Fatal(err)
			}
			if tt.want != (len(got) == 1 && &got[0][0] == &stored[0]) {
				t.Errorf("released %d elements, want the element released: %v", len(got), tt.want)
			}
			stop()
			got = nil
			_ = m.Delete(k0)
			if len(got) != 0 {
				t.Error("a stopped watcher was called")
			}
		})
	}
}

func TestNewTimer(t *testing.T) {
	base := Spec{KeySize: 4, ValueSize: 32, MaxEntries: 2, HasTimer: true, TimerOff: 8}
	with := func(f func(*Spec)) Spec {
		s := base
		f(&s)
		return s
	}
	tests := []struct {
		name string
		spec Spec
		want error
	}{
		{"array", with(func(s *Spec) { s.Type = TypeArray }), nil},
		{"hash", with(func(s *Spec) { s.Type = TypeHash }), nil},
		{"LRU hash", with(func(s *Spec) { s.Type = TypeLRUHash }), nil},
		{"per-CPU array", with(func(s *Spec) { s.Type = TypePerCPUArray }), ErrNotSupported},
		{"per-CPU hash", with(func(s *Spec) { s.Type = TypePerCPUHash }), ErrNotSupported},
		{"LRU per-CPU hash", with(func(s *Spec) { s.Type = TypeLRUPerCPUHash }), ErrNotSupported},
		{"unaligned", with(func(s *Spec) { s.Type = TypeArray; s.TimerOff = 4 }), ErrInvalidSpec},
		{"out of range", with(func(s *Spec) { s.Type = TypeArray; s.TimerOff = 24 }), ErrInvalidSpec},
		{"overlaps the lock", with(func(s *Spec) { s.Type = TypeHash; s.HasSpinLock = true; s.SpinLockOff = 12 }), ErrInvalidSpec},
		{"next to the lock", with(func(s *Spec) { s.Type = TypeHash; s.HasSpinLock = true; s.SpinLockOff = 24 }), nil},
		{"offset ignored without the flag", with(func(s *Spec) { s.Type = TypeArray; s.HasTimer = false; s.TimerOff = 3 }), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := New(tt.spec)
			if tt.want != nil {
				if !errors.Is(err, tt.want) {
					t.Errorf("error %v, want %v", err, tt.want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			off, ok := m.(TimerMap).Timer()
			if ok != tt.spec.HasTimer || (ok && off != tt.spec.TimerOff) {
				t.Errorf("Timer() = %d, %v", off, ok)
			}
		})
	}
}

func TestWithTimerPanics(t *testing.T) {
	for name, f := range map[string]func(){
		"unaligned":    func() { NewArray(32, 1, WithTimer(4)) },
		"out of range": func() { NewHash(4, 16, 1, WithTimer(8)) },
		"lru lock":     func() { NewLRUHash(4, 32, 1, 0, 1, WithSpinLock(0)) },
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Error("no panic")
				}
			}()
			f()
		})
	}
}
