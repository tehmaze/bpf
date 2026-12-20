package maps

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func idKey(id uint32) []byte { return binary.NativeEndian.AppendUint32(nil, id) }

func TestStackTraceCreate(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		value, entries, flags uint32
		ok                    bool
	}{
		{"one frame", 8, 1, 0, true},
		{"deepest", 8 * StackMaxDepth, 4, 0, true},
		{"too deep", 8*StackMaxDepth + 8, 4, 0, false},
		{"zero value", 0, 4, 0, false},
		{"not a multiple of 8", 12, 4, 0, false},
		{"no entries", 16, 0, 0, false},
		{"build id", 64, 4, StackBuildID, true},
		{"build id, 8 bytes per frame", 8, 4, StackBuildID, false},
		{"build id, 40 bytes", 40, 4, StackBuildID, false},
		{"build id, deepest", 32 * StackMaxDepth, 4, StackBuildID, true},
		{"build id, too deep", 32 * (StackMaxDepth + 1), 4, StackBuildID, false},
		{"prealloc flag", 16, 4, 1, false},
		{"rdonly flag", 16, 4, 1 << 3, true},
	} {
		_, err := NewStackTrace(tc.value, tc.entries, tc.flags)
		if (err == nil) != tc.ok || (err != nil && !errors.Is(err, ErrInvalidSpec)) {
			t.Errorf("%s: %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
	if _, err := New(Spec{Type: TypeStackTrace, KeySize: 8, ValueSize: 16, MaxEntries: 4}); !errors.Is(err, ErrInvalidSpec) {
		t.Errorf("New with key size 8: %v", err)
	}
	m, err := New(Spec{Type: TypeStackTrace, KeySize: 4, ValueSize: 16, MaxEntries: 5})
	if err != nil {
		t.Fatal(err)
	}
	if st := m.(*StackTrace); st.Buckets() != 8 || st.Depth() != 2 || st.Type() != TypeStackTrace {
		t.Errorf("buckets %d, depth %d", st.Buckets(), st.Depth())
	}
}

func TestStackTraceSyscalls(t *testing.T) {
	m, _ := NewStackTrace(24, 8, 0)
	if m.Lookup(idKey(0)) != nil || m.Lookup([]byte{1}) != nil || m.Lookup(idKey(99)) != nil {
		t.Error("lookup of an empty bucket returned a value")
	}
	if err := m.Update(idKey(0), make([]byte, 24), UpdateAny); !errors.Is(err, ErrInvalidOperation) {
		t.Errorf("update: %v, want EINVAL", err)
	}
	id, err := m.Put([]uint64{1, 2}, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := binary.LittleEndian.AppendUint64(binary.LittleEndian.AppendUint64(nil, 1), 2)
	want = append(want, make([]byte, 8)...)
	if got := m.Lookup(idKey(id)); !bytes.Equal(got, want) {
		t.Errorf("lookup = %x, want %x", got, want)
	}
	if k, err := m.NextKey(nil); err != nil || !bytes.Equal(k, idKey(id)) {
		t.Errorf("first key = %v, %v", k, err)
	}
	if k, err := m.NextKey(idKey(id)); !errors.Is(err, ErrKeyNotExist) {
		t.Errorf("key after the last = %v, %v", k, err)
	}
	if _, err := m.NextKey([]byte{1}); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("short key: %v", err)
	}
	if err := m.Delete(idKey(id)); err != nil {
		t.Error(err)
	}
	if err := m.Delete(idKey(id)); !errors.Is(err, ErrKeyNotExist) {
		t.Errorf("second delete: %v", err)
	}
	if err := m.Delete(idKey(99)); !errors.Is(err, ErrFull) {
		t.Errorf("delete past the buckets: %v, want E2BIG", err)
	}
	if _, err := m.NextKey(nil); !errors.Is(err, ErrKeyNotExist) {
		t.Errorf("walk of an empty map: %v", err)
	}
}

func TestStackTraceNextKeyOrder(t *testing.T) {
	m, _ := NewStackTrace(8, 1024, 0)
	var ids []uint32
	for i := range 20 {
		if id, err := m.Put([]uint64{uint64(i)}, false, 0); err == nil {
			ids = append(ids, id)
		}
	}
	var got []uint32
	var k []byte
	for {
		next, err := m.NextKey(k)
		if err != nil {
			break
		}
		got = append(got, binary.NativeEndian.Uint32(next))
		k = next
	}
	if len(got) != m.Len() || len(got) != len(ids) {
		t.Fatalf("walked %d ids, map holds %d, put %d", len(got), m.Len(), len(ids))
	}
	for i := 1; i < len(got); i++ {
		if got[i] <= got[i-1] {
			t.Errorf("ids not increasing: %v", got)
		}
	}
}

func TestStackTraceBuildID(t *testing.T) {
	m, _ := NewStackTrace(64, 8, StackBuildID)
	id, err := m.Put([]uint64{0x1234, 0x5678}, true, 0)
	if err != nil {
		t.Fatal(err)
	}
	v := m.Lookup(idKey(id))
	if len(v) != 64 || binary.LittleEndian.Uint32(v) != uint32(StackBuildIDIP) ||
		binary.LittleEndian.Uint64(v[24:]) != 0x1234 || binary.LittleEndian.Uint64(v[56:]) != 0x5678 {
		t.Errorf("value %x", v)
	}
	if got, _ := m.Frames(id); len(got) != 2 || got[1] != 0x5678 {
		t.Errorf("frames %x", got)
	}
	// A kernel stack in a build id map is plain addresses.
	id, _ = m.Put([]uint64{7}, false, 0)
	if v := m.Lookup(idKey(id)); binary.LittleEndian.Uint64(v) != 7 {
		t.Errorf("kernel stack value %x", v)
	}
}

func TestStackTracePutErrors(t *testing.T) {
	m, _ := NewStackTrace(16, 1, 0)
	if _, err := m.Put(nil, false, 0); !errors.Is(err, ErrInvalidValue) {
		t.Errorf("empty stack: %v", err)
	}
	if _, err := m.Put([]uint64{1, 2, 3}, false, 0); err != nil {
		t.Fatal(err)
	}
	// Truncated to two frames: the same stack as {1, 2}.
	if _, err := m.Put([]uint64{1, 2}, false, 0); err != nil {
		t.Errorf("same truncated stack: %v", err)
	}
	if _, err := m.Put([]uint64{9}, false, 0); !errors.Is(err, ErrKeyExist) {
		t.Errorf("different stack: %v", err)
	}
	if Errno(ErrKeyExist) != 17 {
		t.Error("errno")
	}
}
