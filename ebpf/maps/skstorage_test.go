package maps

import (
	"bytes"
	"errors"
	"testing"

	"github.com/tehmaze/bpf/ebpf/ctx"
)

func TestSkStorageTypedAPI(t *testing.T) {
	a, b := &ctx.Socket{}, &ctx.Socket{}
	m := NewSkStorage(4)
	if m.Type() != TypeSkStorage || m.KeySize() != 4 || m.ValueSize() != 4 || m.MaxEntries() != 0 {
		t.Errorf("shape: %v %d %d %d", m.Type(), m.KeySize(), m.ValueSize(), m.MaxEntries())
	}
	if m.Get(a) != nil {
		t.Error("value for a socket that has none")
	}
	v := m.GetOrCreate(a, []byte{7, 8})
	if !bytes.Equal(v, []byte{7, 8, 0, 0}) {
		t.Errorf("created %v, want the padded initial value", v)
	}
	if again := m.GetOrCreate(a, []byte{9}); !bytes.Equal(again, []byte{7, 8, 0, 0}) {
		t.Errorf("second GetOrCreate replaced the value: %v", again)
	}
	if m.Get(b) != nil {
		t.Error("another socket sees the value")
	}
	for _, tc := range []struct {
		name  string
		sk    *ctx.Socket
		value []byte
		flags uint64
		want  error
	}{
		{"noexist on a present socket", a, []byte{0, 0, 0, 0}, UpdateNoExist, ErrKeyExist},
		{"exist on an absent socket", b, []byte{0, 0, 0, 0}, UpdateExist, ErrKeyNotExist},
		{"any on an absent socket", b, []byte{2, 0, 0, 0}, UpdateAny, nil},
		{"short value", b, []byte{1}, UpdateAny, ErrInvalidValue},
		{"bad flags", b, []byte{0, 0, 0, 0}, 3, ErrInvalidFlags},
	} {
		if err := m.Set(tc.sk, tc.value, tc.flags); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
	if m.Len() != 2 {
		t.Errorf("Len = %d, want 2", m.Len())
	}
	if err := m.DeleteSocket(a); err != nil {
		t.Errorf("delete: %v", err)
	}
	if err := m.DeleteSocket(a); !errors.Is(err, ErrKeyNotExist) {
		t.Errorf("second delete: %v, want ErrKeyNotExist", err)
	}
}

func TestSkStorageSyscallSide(t *testing.T) {
	sk := &ctx.Socket{}
	m := NewSkStorage(2, WithSocketFD(func(fd uint32) (*ctx.Socket, error) {
		switch fd {
		case 7:
			return sk, nil
		case 9:
			return nil, ErrNotSocket
		}
		return nil, ErrBadFD
	}))
	key, other := fdKey(7), fdKey(8)
	if err := m.Update(fdKey(9), []byte{1, 2}, UpdateAny); Errno(err) != 88 {
		t.Errorf("Update of a file that is not a socket: %v (errno %d), want ENOTSOCK", err, Errno(err))
	}
	if m.Lookup(key) != nil {
		t.Error("lookup of a socket without a value")
	}
	if err := m.Update(key, []byte{1, 2}, UpdateAny); err != nil {
		t.Fatal(err)
	}
	if got := m.Get(sk); !bytes.Equal(got, []byte{1, 2}) {
		t.Errorf("program side sees %v", got)
	}
	if !bytes.Equal(m.Lookup(key), []byte{1, 2}) {
		t.Errorf("Lookup = %v", m.Lookup(key))
	}
	for name, err := range map[string]error{
		"update":  m.Update(other, []byte{1, 2}, UpdateAny),
		"delete":  m.Delete(other),
		"bad key": func() error { _, e := m.socket([]byte{1}); return e }(),
	} {
		if name == "bad key" {
			if !errors.Is(err, ErrInvalidKey) {
				t.Errorf("%s: %v, want ErrInvalidKey", name, err)
			}
			continue
		}
		if !errors.Is(err, ErrBadFD) {
			t.Errorf("%s of an unknown descriptor: %v, want ErrBadFD", name, err)
		}
	}
	if err := m.Delete(key); err != nil {
		t.Error(err)
	}
	if err := m.Delete(key); !errors.Is(err, ErrKeyNotExist) {
		t.Errorf("second delete: %v", err)
	}
	if _, err := m.NextKey(nil); Errno(err) != 524 {
		t.Errorf("NextKey errno %d, want 524", Errno(err))
	}
	if err := NewSkStorage(2).Update(key, []byte{1, 2}, UpdateAny); !errors.Is(err, ErrBadFD) {
		t.Errorf("without a resolver: %v, want ErrBadFD", err)
	}
}

func TestNewSkStorage(t *testing.T) {
	ok := Spec{Type: TypeSkStorage, KeySize: 4, ValueSize: 8, Flags: 1}
	if m, err := New(ok); err != nil || m.Type() != TypeSkStorage {
		t.Fatalf("valid spec: %v", err)
	}
	clone := ok
	clone.Flags |= 1 << 9
	if _, err := New(clone); err != nil {
		t.Errorf("BPF_F_CLONE: %v", err)
	}
	for name, mod := range map[string]func(*Spec){
		"prealloc":        func(s *Spec) { s.Flags = 0 },
		"max entries":     func(s *Spec) { s.MaxEntries = 1 },
		"key size":        func(s *Spec) { s.KeySize = 8 },
		"value size 0":    func(s *Spec) { s.ValueSize = 0 },
		"value too big":   func(s *Spec) { s.ValueSize = SkStorageMaxValueSize + 1 },
		"numa node":       func(s *Spec) { s.Flags |= 1 << 2 },
		"read-only":       func(s *Spec) { s.Flags |= 1 << 3 },
		"write-only":      func(s *Spec) { s.Flags |= 1 << 4 },
		"read-only prog":  func(s *Spec) { s.Flags |= 1 << 7 },
		"write-only prog": func(s *Spec) { s.Flags |= 1 << 8 },
	} {
		s := ok
		mod(&s)
		if _, err := New(s); !errors.Is(err, ErrInvalidSpec) {
			t.Errorf("%s: %v, want ErrInvalidSpec", name, err)
		}
	}
	big := ok
	big.ValueSize = SkStorageMaxValueSize
	if _, err := New(big); err != nil {
		t.Errorf("largest value: %v", err)
	}
}
