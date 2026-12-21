package maps

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func cgKey(id uint64, attach uint32) []byte {
	k := make([]byte, CgroupStorageKeySize)
	binary.LittleEndian.PutUint64(k, id)
	binary.LittleEndian.PutUint32(k[8:], attach)
	return k
}

func TestNewCgroupStorage(t *testing.T) {
	for _, tc := range []struct {
		name string
		typ  Type
		spec Spec
		ok   bool
	}{
		{"valid", TypeCgroupStorage, Spec{KeySize: 16, ValueSize: 8}, true},
		{"id key", TypeCgroupStorage, Spec{KeySize: 8, ValueSize: 8}, true},
		{"numa node and access flags", TypeCgroupStorage, Spec{KeySize: 16, ValueSize: 8, Flags: 1<<2 | 1<<3 | 1<<8}, true},
		{"value of a page", TypeCgroupStorage, Spec{KeySize: 16, ValueSize: 4096}, true},
		{"per-CPU", TypePerCPUCgroupStorage, Spec{KeySize: 16, ValueSize: 8}, true},
		{"largest value", TypeCgroupStorage, Spec{KeySize: 16, ValueSize: CgroupStorageMaxValueSize}, true},
		{"largest per-CPU value", TypePerCPUCgroupStorage, Spec{KeySize: 16, ValueSize: PerCPUCgroupStorageMaxValueSize}, true},
		{"per-CPU value above the limit", TypePerCPUCgroupStorage, Spec{KeySize: 16, ValueSize: PerCPUCgroupStorageMaxValueSize + 1}, false},
		{"key size 4", TypeCgroupStorage, Spec{KeySize: 4, ValueSize: 8}, false},
		{"key size 12", TypeCgroupStorage, Spec{KeySize: 12, ValueSize: 8}, false},
		{"value size 0", TypeCgroupStorage, Spec{KeySize: 16}, false},
		{"value above the limit", TypeCgroupStorage, Spec{KeySize: 16, ValueSize: 65536}, false},
		{"max entries", TypeCgroupStorage, Spec{KeySize: 16, ValueSize: 8, MaxEntries: 1}, false},
		{"no prealloc flag", TypeCgroupStorage, Spec{KeySize: 16, ValueSize: 8, Flags: 1}, false},
		{"per-CPU max entries", TypePerCPUCgroupStorage, Spec{KeySize: 16, ValueSize: 8, MaxEntries: 1}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.spec.Type = tc.typ
			m, err := New(tc.spec)
			if tc.ok {
				if err != nil {
					t.Fatal(err)
				}
				if m.Type() != tc.typ || m.MaxEntries() != 0 || m.KeySize() != tc.spec.KeySize || m.ValueSize() != tc.spec.ValueSize {
					t.Errorf("shape: %v %d %d %d", m.Type(), m.KeySize(), m.ValueSize(), m.MaxEntries())
				}
			} else if !errors.Is(err, ErrInvalidSpec) {
				t.Errorf("err = %v, want ErrInvalidSpec", err)
			}
		})
	}
}

func TestCgroupStorageSyscalls(t *testing.T) {
	m := NewCgroupStorage(CgroupStorageKeySize, 4)
	key := cgKey(42, 1)
	v := []byte{1, 2, 3, 4}

	if m.Lookup(key) != nil {
		t.Error("lookup of a cgroup without storage")
	}
	for _, tc := range []struct {
		name  string
		flags uint64
		want  error
	}{
		{"any without storage", UpdateAny, ErrKeyNotExist},
		{"exist without storage", UpdateExist, ErrKeyNotExist},
		{"noexist", UpdateNoExist, ErrInvalidFlags},
		{"flags 3", 3, ErrInvalidFlags},
	} {
		if err := m.Update(key, v, tc.flags); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
	if m.Len() != 0 {
		t.Fatal("the syscall side created a storage")
	}

	local := m.Attach(42, 1)
	if !bytes.Equal(local, make([]byte, 4)) {
		t.Fatalf("new storage = %v, want zeroes", local)
	}
	if err := m.Update(key, v, UpdateExist); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(local, v) {
		t.Errorf("update did not write in place: %v", local)
	}
	if got := m.Lookup(key); !bytes.Equal(got, v) {
		t.Errorf("lookup = %v, want %v", got, v)
	}
	if err := m.Update(key, v[:2], UpdateAny); !errors.Is(err, ErrInvalidValue) {
		t.Errorf("short value: %v", err)
	}
	if err := m.Update(key[:8], v, UpdateAny); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("short key: %v", err)
	}
	if err := m.Delete(key); !errors.Is(err, ErrInvalidOperation) || Errno(err) != eINVAL {
		t.Errorf("delete: %v, want EINVAL", err)
	}
	if m.Lookup(key) == nil {
		t.Error("delete removed the storage")
	}
	if got := m.Lookup(cgKey(42, 2)); got != nil {
		t.Errorf("storage of another attach type: %v", got)
	}
}

func TestCgroupStorageLocalAndDetach(t *testing.T) {
	m := NewCgroupStorage(CgroupStorageKeySize, 4, WithCgroupAttachType(2))
	l := m.Local(7)
	l[0] = 9
	if got := m.Lookup(cgKey(7, 2)); got == nil || got[0] != 9 {
		t.Errorf("Local storage = %v, want attach type 2", got)
	}
	if again := m.Local(7); &again[0] != &l[0] {
		t.Error("Local returned another storage the second time")
	}
	if err := m.Detach(7, 1); !errors.Is(err, ErrKeyNotExist) {
		t.Errorf("detach of another attach type: %v", err)
	}
	if err := m.Detach(7, 2); err != nil || m.Len() != 0 {
		t.Errorf("detach: %v, %d storages left", err, m.Len())
	}
}

func TestCgroupStorageIDKeyIgnoresAttachType(t *testing.T) {
	m := NewCgroupStorage(CgroupStorageIDKeySize, 4, WithCgroupAttachType(5))
	a := m.Attach(3, 1)
	b := m.Attach(3, 9)
	if &a[0] != &b[0] || m.Len() != 1 {
		t.Errorf("one cgroup has %d storages, want 1", m.Len())
	}
	if m.Local(3)[0] != a[0] || &m.Local(3)[0] != &a[0] {
		t.Error("Local picked another storage")
	}
	key := binary.LittleEndian.AppendUint64(nil, 3)
	if m.Lookup(key) == nil {
		t.Error("lookup by id")
	}
}

func TestCgroupStorageNextKey(t *testing.T) {
	m := NewCgroupStorage(CgroupStorageKeySize, 4)
	if _, err := m.NextKey(nil); !errors.Is(err, ErrKeyNotExist) {
		t.Errorf("empty map: %v", err)
	}
	m.Attach(9, 0)
	m.Attach(2, 5)
	m.Attach(2, 1)
	want := [][]byte{cgKey(2, 1), cgKey(2, 5), cgKey(9, 0)}
	var got [][]byte
	var k []byte
	for {
		next, err := m.NextKey(k)
		if err != nil {
			if !errors.Is(err, ErrKeyNotExist) {
				t.Fatal(err)
			}
			break
		}
		got = append(got, next)
		k = next
	}
	if len(got) != len(want) {
		t.Fatalf("walk = %v, want %v", got, want)
	}
	for i := range want {
		if !bytes.Equal(got[i], want[i]) {
			t.Errorf("key %d = %v, want %v", i, got[i], want[i])
		}
	}
	if _, err := m.NextKey(cgKey(4, 4)); !errors.Is(err, ErrKeyNotExist) {
		t.Errorf("next of an absent key: %v", err)
	}
	if _, err := m.NextKey([]byte{1}); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("next of a short key: %v", err)
	}
}

func TestPerCPUCgroupStorage(t *testing.T) {
	m := NewPerCPUCgroupStorage(CgroupStorageKeySize, 4, 3)
	key := cgKey(1, 0)
	if m.LookupAll(key) != nil || m.Lookup(key) != nil {
		t.Error("lookup without storage")
	}
	if err := m.Update(key, []byte{1, 0, 0, 0}, UpdateAny); !errors.Is(err, ErrKeyNotExist) {
		t.Errorf("update without storage: %v", err)
	}
	if m.Local(1, 3) != nil {
		t.Error("Local for a CPU the map does not have")
	}
	m.Local(1, 2)[0] = 7
	if got := m.LookupAll(key); len(got) != 24 || got[16] != 7 || got[0] != 0 || got[8] != 0 {
		t.Errorf("LookupAll = %v, want 7 on CPU 2 only", got)
	}
	if err := m.UpdateCPU(key, []byte{5, 0, 0, 0}, 1, UpdateExist); err != nil {
		t.Fatal(err)
	}
	if got := m.LookupCPU(key, 1); got[0] != 5 {
		t.Errorf("CPU 1 = %v", got)
	}
	if err := m.UpdateCPU(key, []byte{5, 0, 0, 0}, 3, UpdateAny); !errors.Is(err, ErrInvalidCPU) {
		t.Errorf("UpdateCPU past the CPUs: %v", err)
	}
	all := make([]byte, 24)
	all[0], all[8], all[16] = 1, 2, 3
	if err := m.UpdateAll(key, all, UpdateAny); err != nil {
		t.Fatal(err)
	}
	if got := m.LookupAll(key); got[0] != 1 || got[8] != 2 || got[16] != 3 {
		t.Errorf("LookupAll after UpdateAll = %v", got)
	}
	if err := m.UpdateAll(key, all[:12], UpdateAny); !errors.Is(err, ErrInvalidValue) {
		t.Errorf("UpdateAll with a short buffer: %v", err)
	}
	if err := m.Update(key, []byte{4, 0, 0, 0}, UpdateAny); err != nil {
		t.Fatal(err)
	}
	if got := m.LookupAll(key); got[0] != 4 || got[8] != 4 || got[16] != 4 {
		t.Errorf("Update did not fill every CPU: %v", got)
	}
	if err := m.Delete(key); !errors.Is(err, ErrInvalidOperation) {
		t.Errorf("delete: %v", err)
	}
	if next, err := m.NextKey(nil); err != nil || !bytes.Equal(next, key) {
		t.Errorf("NextKey = %v, %v", next, err)
	}
}
