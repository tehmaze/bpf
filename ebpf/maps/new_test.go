package maps

import (
	"errors"
	"testing"
)

func TestNew(t *testing.T) {
	tests := []struct {
		name string
		spec Spec
		want Type
		err  error
	}{
		{"hash", Spec{Type: TypeHash, KeySize: 4, ValueSize: 8, MaxEntries: 4}, TypeHash, nil},
		{"hash zero key", Spec{Type: TypeHash, ValueSize: 8, MaxEntries: 4}, 0, ErrInvalidSpec},
		{"array", Spec{Type: TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 4}, TypeArray, nil},
		{"array key 8", Spec{Type: TypeArray, KeySize: 8, ValueSize: 8, MaxEntries: 4}, 0, ErrInvalidSpec},
		{"array too large", Spec{Type: TypeArray, KeySize: 4, ValueSize: 1 << 20, MaxEntries: 1 << 20}, 0, ErrInvalidSpec},
		{"percpu array", Spec{Type: TypePerCPUArray, KeySize: 4, ValueSize: 8, MaxEntries: 4, CPUs: 2}, TypePerCPUArray, nil},
		{"percpu hash", Spec{Type: TypePerCPUHash, KeySize: 4, ValueSize: 8, MaxEntries: 4}, TypePerCPUHash, nil},
		{"lru", Spec{Type: TypeLRUHash, KeySize: 4, ValueSize: 8, MaxEntries: 4}, TypeLRUHash, nil},
		{"lru percpu", Spec{Type: TypeLRUPerCPUHash, KeySize: 4, ValueSize: 8, MaxEntries: 4, CPUs: 2}, TypeLRUPerCPUHash, nil},
		{"prog array", Spec{Type: TypeProgArray, KeySize: 4, ValueSize: 4, MaxEntries: 4}, TypeProgArray, nil},
		{"cgroup array", Spec{Type: TypeCgroupArray, KeySize: 4, ValueSize: 4, MaxEntries: 1}, TypeCgroupArray, nil},
		{"cgroup array without entries", Spec{Type: TypeCgroupArray, KeySize: 4, ValueSize: 4}, 0, ErrInvalidSpec},
		{"cgroup array value 8", Spec{Type: TypeCgroupArray, KeySize: 4, ValueSize: 8, MaxEntries: 1}, 0, ErrInvalidSpec},
		{"cgroup array read-only", Spec{Type: TypeCgroupArray, KeySize: 4, ValueSize: 4, MaxEntries: 1, Flags: FlagRdonlyProg}, 0, ErrInvalidSpec},
		{"perf", Spec{Type: TypePerfEventArray, KeySize: 4, ValueSize: 4, MaxEntries: 2}, TypePerfEventArray, nil},
		{"lpm", Spec{Type: TypeLPMTrie, KeySize: 8, ValueSize: 4, MaxEntries: 4, Flags: LPMNoPrealloc}, TypeLPMTrie, nil},
		{"lpm prealloc", Spec{Type: TypeLPMTrie, KeySize: 8, ValueSize: 4, MaxEntries: 4}, 0, ErrInvalidSpec},
		{"queue", Spec{Type: TypeQueue, ValueSize: 4, MaxEntries: 4}, TypeQueue, nil},
		{"stack", Spec{Type: TypeStack, ValueSize: 4, MaxEntries: 4}, TypeStack, nil},
		{"queue with key", Spec{Type: TypeQueue, KeySize: 4, ValueSize: 4, MaxEntries: 4}, 0, ErrInvalidSpec},
		{"bloom", Spec{Type: TypeBloomFilter, ValueSize: 4, MaxEntries: 4, MapExtra: 3}, TypeBloomFilter, nil},
		{"bloom extra 16", Spec{Type: TypeBloomFilter, ValueSize: 4, MaxEntries: 4, MapExtra: 16}, 0, ErrInvalidSpec},
		{"ringbuf", Spec{Type: TypeRingBuf, MaxEntries: 4096}, TypeRingBuf, nil},
		{"ringbuf size", Spec{Type: TypeRingBuf, MaxEntries: 4000}, 0, ErrInvalidSpec},
		{"sockmap", Spec{Type: TypeSockMap, KeySize: 4, ValueSize: 4, MaxEntries: 4}, 0, ErrUnsupportedType},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := New(tt.spec)
			if tt.err != nil {
				if !errors.Is(err, tt.err) {
					t.Fatalf("New = %v, %v; want error %v", m, err, tt.err)
				}
				if Errno(err) != eINVAL {
					t.Errorf("Errno = %d, want EINVAL", Errno(err))
				}
				return
			}
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			if m.Type() != tt.want {
				t.Errorf("type %v, want %v", m.Type(), tt.want)
			}
		})
	}
}

func TestCgroupArraySlotsStayEmpty(t *testing.T) {
	m, err := New(Spec{Type: TypeCgroupArray, KeySize: 4, ValueSize: 4, MaxEntries: 2})
	if err != nil {
		t.Fatal(err)
	}
	key := []byte{1, 0, 0, 0}
	if v := m.Lookup(key); v != nil {
		t.Errorf("Lookup = %v, want nil", v)
	}
	if err := m.Update(key, key, UpdateAny); !errors.Is(err, ErrInvalidOperation) {
		t.Errorf("Update = %v, want %v", err, ErrInvalidOperation)
	}
	if err := m.Delete(key); !errors.Is(err, ErrKeyNotExist) {
		t.Errorf("Delete = %v, want %v", err, ErrKeyNotExist)
	}
	if err := m.Delete([]byte{2, 0, 0, 0}); !errors.Is(err, ErrFull) {
		t.Errorf("Delete past the end = %v, want %v", err, ErrFull)
	}
}
