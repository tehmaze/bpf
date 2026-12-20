package maps

import (
	"bytes"
	"encoding/binary"
	"errors"
	"iter"
	"sync"
	"testing"
)

// perCPUMaps builds each per-CPU type with the same shape: 3 CPUs, 5-byte
// values (padded to 8 in the syscall layout) and room for 4 keys.
func perCPUMaps() map[string]PerCPU {
	return map[string]PerCPU{
		"array":    NewPerCPUArray(5, 4, 3),
		"hash":     NewPerCPUHash(4, 5, 4, 3),
		"lru":      NewLRUPerCPUHash(4, 5, 4, 0, 3),
		"lru-nocm": NewLRUPerCPUHash(4, 5, 4, FlagNoCommonLRU, 3),
	}
}

func TestPerCPUMetadata(t *testing.T) {
	want := map[string]Type{"array": TypePerCPUArray, "hash": TypePerCPUHash, "lru": TypeLRUPerCPUHash, "lru-nocm": TypeLRUPerCPUHash}
	for name, m := range perCPUMaps() {
		if m.Type() != want[name] || m.KeySize() != 4 || m.ValueSize() != 5 || m.MaxEntries() != 4 && name != "lru-nocm" || m.CPUs() != 3 {
			t.Errorf("%s: type %v key %d value %d max %d cpus %d", name, m.Type(), m.KeySize(), m.ValueSize(), m.MaxEntries(), m.CPUs())
		}
	}
	if got := NewLRUPerCPUHash(4, 5, 4, FlagNoCommonLRU, 3).MaxEntries(); got != 6 {
		t.Errorf("max entries with 3 CPU lists = %d, want 6 (rounded up)", got)
	}
}

func TestPerCPUUpdateCPUZeroesOthers(t *testing.T) {
	for name, m := range perCPUMaps() {
		t.Run(name, func(t *testing.T) {
			k := key(1)
			if err := m.UpdateCPU(k, []byte{1, 2, 3, 4, 5}, 1, UpdateAny); err != nil {
				t.Fatal(err)
			}
			want := make([]byte, 24)
			copy(want[8:], []byte{1, 2, 3, 4, 5})
			if got := m.LookupAll(k); !bytes.Equal(got, want) {
				t.Fatalf("LookupAll = %v, want %v", got, want)
			}
			if got := m.LookupCPU(k, 1); !bytes.Equal(got, []byte{1, 2, 3, 4, 5}) {
				t.Fatalf("LookupCPU(1) = %v", got)
			}
			if got := m.LookupCPU(k, 0); !bytes.Equal(got, make([]byte, 5)) {
				t.Fatalf("LookupCPU(0) = %v, want zeros", got)
			}
			// An update from another CPU leaves the first CPU's value.
			if err := m.UpdateCPU(k, []byte{9, 9, 9, 9, 9}, 2, UpdateExist); err != nil {
				t.Fatal(err)
			}
			copy(want[16:], []byte{9, 9, 9, 9, 9})
			if got := m.LookupAll(k); !bytes.Equal(got, want) {
				t.Fatalf("LookupAll after second CPU = %v, want %v", got, want)
			}
		})
	}
}

func TestPerCPUPlainMapMethods(t *testing.T) {
	for name, m := range perCPUMaps() {
		t.Run(name, func(t *testing.T) {
			k := key(2)
			if err := m.UpdateCPU(k, []byte{7, 7, 7, 7, 7}, 2, UpdateAny); err != nil {
				t.Fatal(err)
			}
			if got := m.Lookup(k); !bytes.Equal(got, make([]byte, 5)) {
				t.Fatalf("Lookup reads CPU 0: %v", got)
			}
			if err := m.Update(k, []byte{1, 2, 3, 4, 5}, UpdateAny); err != nil {
				t.Fatal(err)
			}
			for cpu := range uint32(3) {
				if got := m.LookupCPU(k, cpu); !bytes.Equal(got, []byte{1, 2, 3, 4, 5}) {
					t.Errorf("cpu %d = %v after plain Update", cpu, got)
				}
			}
		})
	}
}

func TestPerCPUUpdateAll(t *testing.T) {
	for name, m := range perCPUMaps() {
		t.Run(name, func(t *testing.T) {
			k := key(0)
			in := make([]byte, 24)
			for i := range in {
				in[i] = byte(i + 1)
			}
			if err := m.UpdateAll(k, in, UpdateAny); err != nil {
				t.Fatal(err)
			}
			got := m.LookupAll(k)
			for cpu := range 3 {
				if !bytes.Equal(got[cpu*8:cpu*8+5], in[cpu*8:cpu*8+5]) {
					t.Errorf("cpu %d = %v, want %v", cpu, got[cpu*8:cpu*8+5], in[cpu*8:cpu*8+5])
				}
				if !bytes.Equal(got[cpu*8+5:cpu*8+8], in[cpu*8+5:cpu*8+8]) {
					t.Errorf("cpu %d padding = %v, want %v", cpu, got[cpu*8+5:cpu*8+8], in[cpu*8+5:cpu*8+8])
				}
			}
			// The result is a copy.
			got[0] = 0xee
			if m.LookupCPU(k, 0)[0] == 0xee {
				t.Error("LookupAll aliases the storage")
			}
			if err := m.UpdateAll(k, in[:23], UpdateAny); !errors.Is(err, ErrInvalidValue) {
				t.Errorf("short UpdateAll = %v, want ErrInvalidValue", err)
			}
		})
	}
}

func TestPerCPUErrors(t *testing.T) {
	val := []byte{1, 2, 3, 4, 5}
	for name, m := range perCPUMaps() {
		t.Run(name, func(t *testing.T) {
			if err := m.UpdateCPU(key(1), val, 1, UpdateAny); err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				step  string
				err   error
				want  error
				errno int
			}{
				{"noexist present", m.UpdateCPU(key(1), val, 0, UpdateNoExist), ErrKeyExist, 17},
				{"bad flags", m.UpdateCPU(key(1), val, 0, 3), ErrInvalidFlags, 22},
				{"bad key size", m.UpdateCPU([]byte{1}, val, 0, 0), ErrInvalidKey, 22},
				{"bad value size", m.UpdateCPU(key(1), val[:2], 0, 0), ErrInvalidValue, 22},
				{"bad cpu", m.UpdateCPU(key(1), val, 3, 0), ErrInvalidCPU, 22},
			} {
				if !errors.Is(tc.err, tc.want) || Errno(tc.err) != tc.errno {
					t.Errorf("%s: %v (errno %d), want %v (%d)", tc.step, tc.err, Errno(tc.err), tc.want, tc.errno)
				}
			}
			if m.LookupCPU(key(1), 3) != nil {
				t.Error("LookupCPU out of range should be nil")
			}
			if m.LookupCPU([]byte{1}, 0) != nil || m.LookupAll([]byte{1}) != nil {
				t.Error("lookup with a bad key should be nil")
			}
		})
	}
}

func TestPerCPUArraySemantics(t *testing.T) {
	a := NewPerCPUArray(8, 2, 2)
	if got := a.LookupAll(key(1)); len(got) != 16 || !bytes.Equal(got, make([]byte, 16)) {
		t.Fatalf("fresh element = %v", got)
	}
	if a.LookupAll(key(2)) != nil || a.LookupCPU(key(2), 0) != nil {
		t.Error("index at the capacity should not exist")
	}
	val := make([]byte, 8)
	for _, tc := range []struct {
		name  string
		err   error
		want  error
		errno int
	}{
		{"index out of range", a.UpdateCPU(key(2), val, 0, UpdateAny), ErrFull, 7},
		{"noexist on an element", a.UpdateCPU(key(0), val, 0, UpdateNoExist), ErrKeyExist, 17},
		{"noexist out of range reports E2BIG first", a.Update(key(5), val, UpdateNoExist), ErrFull, 7},
		{"delete", a.Delete(key(0)), ErrInvalidOperation, 22},
	} {
		if !errors.Is(tc.err, tc.want) || Errno(tc.err) != tc.errno {
			t.Errorf("%s: %v, want %v", tc.name, tc.err, tc.want)
		}
	}
	if err := a.UpdateCPU(key(0), val, 0, UpdateExist); err != nil {
		t.Errorf("UpdateExist on an element: %v", err)
	}
	// A slot cannot grow into its neighbour.
	if v := a.LookupCPU(key(0), 0); cap(v) != 8 {
		t.Errorf("cap = %d", cap(v))
	}
	// Writes through the looked-up slice hit the storage of that CPU only.
	a.LookupCPU(key(1), 1)[0] = 9
	if got := a.LookupAll(key(1)); got[8] != 9 || got[0] != 0 {
		t.Errorf("LookupAll = %v", got)
	}
}

func TestPerCPUHashSemantics(t *testing.T) {
	h := NewPerCPUHash(4, 8, 2, 2)
	val := make([]byte, 8)
	steps := []struct {
		name string
		err  error
		want error
	}{
		{"exist on absent", h.UpdateCPU(key(1), val, 0, UpdateExist), ErrKeyNotExist},
		{"insert 1", h.UpdateCPU(key(1), val, 0, UpdateNoExist), nil},
		{"insert 2", h.UpdateCPU(key(2), val, 1, UpdateAny), nil},
		{"insert 3 full", h.UpdateCPU(key(3), val, 0, UpdateAny), ErrFull},
		{"update 1 when full", h.UpdateCPU(key(1), val, 1, UpdateAny), nil},
		{"delete 3", h.Delete(key(3)), ErrKeyNotExist},
		{"delete 2", h.Delete(key(2)), nil},
		{"insert 3 after delete", h.UpdateCPU(key(3), val, 0, UpdateAny), nil},
	}
	for _, s := range steps {
		if !errors.Is(s.err, s.want) {
			t.Errorf("%s: %v, want %v", s.name, s.err, s.want)
		}
	}
	if h.Len() != 2 {
		t.Errorf("Len = %d", h.Len())
	}
}

type cpuAller interface {
	All() iter.Seq2[[]byte, []byte]
	AllCPU(cpu uint32) iter.Seq2[[]byte, []byte]
}

func TestPerCPUIterate(t *testing.T) {
	for name, m := range perCPUMaps() {
		t.Run(name, func(t *testing.T) {
			for i := range uint32(3) {
				v := bytes.Repeat([]byte{byte(i + 1)}, 5)
				if err := m.UpdateCPU(key(i), v, i, UpdateAny); err != nil {
					t.Fatal(err)
				}
			}
			it := m.(cpuAller)
			collect := func(seq iter.Seq2[[]byte, []byte]) map[uint32]byte {
				got := map[uint32]byte{}
				for k, v := range seq {
					got[binary.LittleEndian.Uint32(k)] = v[0]
				}
				return got
			}
			// Key i was written on CPU i only.
			for cpu := range uint32(3) {
				got := collect(it.AllCPU(cpu))
				for i := range uint32(3) {
					want := byte(0)
					if i == cpu {
						want = byte(i + 1)
					}
					if v, ok := got[i]; !ok || v != want {
						t.Errorf("AllCPU(%d) key %d = %d, %v; want %d", cpu, i, v, ok, want)
					}
				}
			}
			if all := collect(it.All()); all[0] != 1 || all[1] != 0 {
				t.Errorf("All yields CPU 0: %v", all)
			}
			if len(collect(it.AllCPU(3))) != 0 {
				t.Error("AllCPU out of range should be empty")
			}
			n := 0
			for range it.All() {
				n++
				break
			}
			if n != 1 {
				t.Error("early break")
			}
		})
	}
}

func TestPerCPUConcurrent(t *testing.T) {
	for name, m := range perCPUMaps() {
		t.Run(name, func(t *testing.T) {
			var wg sync.WaitGroup
			for cpu := range uint32(3) {
				wg.Add(1)
				go func() {
					defer wg.Done()
					v := bytes.Repeat([]byte{byte(cpu + 1)}, 5)
					for i := range 500 {
						k := key(uint32(i % 4))
						_ = m.UpdateCPU(k, v, cpu, UpdateAny)
						_ = m.LookupCPU(k, cpu)
						_ = m.LookupAll(k)
						_ = m.UpdateAll(k, make([]byte, 24), UpdateAny)
						if i%7 == 0 {
							_ = m.Delete(k)
						}
					}
				}()
			}
			wg.Wait()
		})
	}
}
