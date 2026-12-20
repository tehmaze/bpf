package maps

import (
	"bytes"
	"errors"
	"testing"
)

// pidfds is a resolver with three descriptors: 3 and 4 are tasks, 5 is not.
func pidfds(fd uint32) (uint64, bool) {
	switch fd {
	case 3:
		return 0xffff0003, true
	case 4:
		return 0xffff0004, true
	}
	return 0, false
}

func fdKey(fd byte) []byte { return []byte{fd, 0, 0, 0} }

func TestTaskStorageTypedAPI(t *testing.T) {
	m := NewTaskStorage(4)
	if m.Type() != TypeTaskStorage || m.KeySize() != 4 || m.ValueSize() != 4 || m.MaxEntries() != 0 {
		t.Errorf("shape: %v %d %d %d", m.Type(), m.KeySize(), m.ValueSize(), m.MaxEntries())
	}
	if m.Get(1) != nil {
		t.Error("value for a task that has none")
	}
	v := m.GetOrCreate(1, []byte{7, 8})
	if !bytes.Equal(v, []byte{7, 8, 0, 0}) {
		t.Errorf("created %v, want the padded initial value", v)
	}
	if again := m.GetOrCreate(1, []byte{9}); !bytes.Equal(again, []byte{7, 8, 0, 0}) {
		t.Errorf("second GetOrCreate replaced the value: %v", again)
	}
	v[0] = 1
	if m.Get(1)[0] != 1 {
		t.Error("Get does not alias the storage")
	}
	for _, tc := range []struct {
		name  string
		task  uint64
		value []byte
		flags uint64
		want  error
	}{
		{"noexist on a present task", 1, []byte{0, 0, 0, 0}, UpdateNoExist, ErrKeyExist},
		{"exist on an absent task", 2, []byte{0, 0, 0, 0}, UpdateExist, ErrKeyNotExist},
		{"any on an absent task", 2, []byte{2, 0, 0, 0}, UpdateAny, nil},
		{"short value", 2, []byte{1}, UpdateAny, ErrInvalidValue},
		{"bad flags", 2, []byte{0, 0, 0, 0}, 3, ErrInvalidFlags},
	} {
		if err := m.Set(tc.task, tc.value, tc.flags); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
	if m.Len() != 2 {
		t.Errorf("Len = %d, want 2", m.Len())
	}
	if err := m.DeleteTask(1); err != nil {
		t.Error(err)
	}
	if err := m.DeleteTask(1); !errors.Is(err, ErrKeyNotExist) {
		t.Errorf("second delete: %v", err)
	}
}

func TestTaskStorageSyscallAPI(t *testing.T) {
	m := NewTaskStorage(8, WithTaskFD(pidfds))
	if err := m.Update(fdKey(3), []byte{1, 2, 3, 4, 5, 6, 7, 8}, UpdateNoExist); err != nil {
		t.Fatal(err)
	}
	if got := m.Get(0xffff0003); !bytes.Equal(got, []byte{1, 2, 3, 4, 5, 6, 7, 8}) {
		t.Errorf("task value = %v", got)
	}
	if got := m.Lookup(fdKey(3)); got == nil {
		t.Error("Lookup by pidfd found nothing")
	}
	if got := m.Lookup(fdKey(4)); got != nil {
		t.Errorf("Lookup of a task without a value = %v", got)
	}
	if err := m.Update(fdKey(3), make([]byte, 8), UpdateNoExist); !errors.Is(err, ErrKeyExist) {
		t.Errorf("noexist on a present value: %v", err)
	}
	if err := m.Delete(fdKey(4)); !errors.Is(err, ErrKeyNotExist) || Errno(err) != 2 {
		t.Errorf("delete of an absent value: %v", err)
	}
	if err := m.Delete(fdKey(3)); err != nil {
		t.Error(err)
	}
	for name, err := range map[string]error{
		"update": m.Update(fdKey(5), make([]byte, 8), UpdateAny),
		"delete": m.Delete(fdKey(5)),
	} {
		if !errors.Is(err, ErrBadFD) || Errno(err) != 9 {
			t.Errorf("%s with an unknown fd: %v (errno %d), want EBADF", name, err, Errno(err))
		}
	}
	if m.Lookup(fdKey(5)) != nil {
		t.Error("Lookup of an unknown fd found a value")
	}
	if err := m.Delete([]byte{3, 0}); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("short key: %v", err)
	}
	// 4-byte keys are little endian.
	if err := m.Update([]byte{0, 1, 0, 0}, make([]byte, 8), UpdateAny); !errors.Is(err, ErrBadFD) {
		t.Errorf("fd 256: %v", err)
	}
	if _, err := m.NextKey(nil); !errors.Is(err, ErrNotSupp) || Errno(err) != 524 {
		t.Errorf("NextKey: %v", err)
	}
	bare := NewTaskStorage(4)
	if err := bare.Update(fdKey(3), make([]byte, 4), UpdateAny); !errors.Is(err, ErrBadFD) {
		t.Errorf("no resolver: %v", err)
	}
}

func TestNewTaskStorage(t *testing.T) {
	good := Spec{Type: TypeTaskStorage, KeySize: 4, ValueSize: 16, Flags: 1}
	if m, err := New(good); err != nil || m.Type() != TypeTaskStorage || m.ValueSize() != 16 {
		t.Fatalf("New(%+v) = %v, %v", good, m, err)
	}
	for name, mut := range map[string]func(*Spec){
		"key size":    func(s *Spec) { s.KeySize = 8 },
		"no key":      func(s *Spec) { s.KeySize = 0 },
		"max entries": func(s *Spec) { s.MaxEntries = 1 },
		"prealloc":    func(s *Spec) { s.Flags = 0 },
		"no value":    func(s *Spec) { s.ValueSize = 0 },
	} {
		s := good
		mut(&s)
		if _, err := New(s); !errors.Is(err, ErrInvalidSpec) {
			t.Errorf("%s: %v, want ErrInvalidSpec", name, err)
		}
	}
}
