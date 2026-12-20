package maps

import (
	"bytes"
	"errors"
	"iter"
	"sync"
	"testing"
)

func lruMaps() map[string]Map {
	return map[string]Map{
		"hash":          NewLRUHash(4, 4, 4, 0, 2),
		"percpu":        NewLRUPerCPUHash(4, 4, 4, 0, 2),
		"hash-nocommon": NewLRUHash(4, 4, 4, FlagNoCommonLRU, 1),
	}
}

// mustPut fails the test if an update did.
func mustPut(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// keyed is what the hash-like maps offer for inspection.
type keyed interface {
	Keys() [][]byte
	All() iter.Seq2[[]byte, []byte]
}

func lruLen(m Map) int { return len(m.(keyed).Keys()) }

func has(m Map, k uint32) bool {
	for _, x := range m.(keyed).Keys() {
		if bytes.Equal(x, key(k)) {
			return true
		}
	}
	return false
}

func TestLRUNeverFull(t *testing.T) {
	v := []byte{1, 0, 0, 0}
	for name, m := range lruMaps() {
		t.Run(name, func(t *testing.T) {
			for i := range uint32(100) {
				if err := m.Update(key(i), v, UpdateAny); err != nil {
					t.Fatalf("insert %d: %v", i, err)
				}
				if n := lruLen(m); n > int(m.MaxEntries()) {
					t.Fatalf("%d entries after insert %d, max %d", n, i, m.MaxEntries())
				}
			}
			if n := lruLen(m); n != int(m.MaxEntries()) {
				t.Errorf("%d entries, want a full map of %d", n, m.MaxEntries())
			}
			if !has(m, 99) {
				t.Error("the newest key is missing")
			}
		})
	}
}

func TestLRUFlagsAndErrors(t *testing.T) {
	v := []byte{1, 0, 0, 0}
	for name, m := range lruMaps() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range []struct {
				step  string
				err   error
				want  error
				errno int
			}{
				{"exist on absent", m.Update(key(1), v, UpdateExist), ErrKeyNotExist, 2},
				{"noexist on absent", m.Update(key(1), v, UpdateNoExist), nil, 0},
				{"noexist on present", m.Update(key(1), v, UpdateNoExist), ErrKeyExist, 17},
				{"exist on present", m.Update(key(1), v, UpdateExist), nil, 0},
				{"any on present", m.Update(key(1), v, UpdateAny), nil, 0},
				{"bad flags", m.Update(key(1), v, 3), ErrInvalidFlags, 22},
				{"bad key", m.Update([]byte{1}, v, 0), ErrInvalidKey, 22},
				{"bad value", m.Update(key(1), v[:1], 0), ErrInvalidValue, 22},
				{"delete absent", m.Delete(key(9)), ErrKeyNotExist, 2},
				{"delete present", m.Delete(key(1)), nil, 0},
			} {
				if !errors.Is(tc.err, tc.want) || Errno(tc.err) != tc.errno {
					t.Errorf("%s: %v (errno %d), want %v (%d)", tc.step, tc.err, Errno(tc.err), tc.want, tc.errno)
				}
			}
		})
	}
}

func TestLRUFlagErrorsDoNotEvict(t *testing.T) {
	m := NewLRUHash(4, 4, 2, 0, 1)
	v := make([]byte, 4)
	mustPut(t, m.Update(key(1), v, 0))
	mustPut(t, m.Update(key(2), v, 0))
	if err := m.Update(key(1), v, UpdateNoExist); !errors.Is(err, ErrKeyExist) {
		t.Fatal(err)
	}
	if err := m.Update(key(3), v, UpdateExist); !errors.Is(err, ErrKeyNotExist) {
		t.Fatal(err)
	}
	if !has(m, 1) || !has(m, 2) || m.Len() != 2 {
		t.Errorf("keys = %v", m.Keys())
	}
}

// TestLRUReferencedSurvives checks the property the kernel guarantees: an
// element used since the last insertion outlives it.
func TestLRUReferencedSurvives(t *testing.T) {
	v := make([]byte, 4)
	touch := map[string]func(m Map, k uint32){
		"lookup": func(m Map, k uint32) {
			if m.Lookup(key(k)) == nil {
				panic("missing")
			}
		},
		"update": func(m Map, k uint32) {
			if err := m.Update(key(k), v, UpdateExist); err != nil {
				panic(err)
			}
		},
	}
	for name, m := range lruMaps() {
		for tn, f := range touch {
			t.Run(name+"/"+tn, func(t *testing.T) {
				for i := range m.MaxEntries() {
					mustPut(t, m.Update(key(i), v, 0))
				}
				f(m, 0) // key 0 is the oldest
				if err := m.Update(key(100), v, 0); err != nil {
					t.Fatal(err)
				}
				if !has(m, 0) {
					t.Errorf("key 0 evicted after a use; keys %v", m.(keyed).Keys())
				}
				if !has(m, 100) {
					t.Error("new key missing")
				}
			})
		}
	}
}

func TestLRUPeekDoesNotReference(t *testing.T) {
	h := NewLRUHash(4, 4, 3, 0, 1)
	v := make([]byte, 4)
	for i := range uint32(3) {
		mustPut(t, h.Update(key(i), v, 0))
	}
	if h.Peek(key(0)) == nil {
		t.Fatal("peek")
	}
	for range h.All() {
	}
	mustPut(t, h.Update(key(10), v, 0))
	if has(h, 0) {
		t.Error("Peek or All kept the oldest key alive")
	}
}

func TestLRUPerCPULookupAllDoesNotReference(t *testing.T) {
	h := NewLRUPerCPUHash(4, 4, 3, 0, 2)
	v := make([]byte, 4)
	for i := range uint32(3) {
		mustPut(t, h.Update(key(i), v, 0))
	}
	h.LookupAll(key(0))
	mustPut(t, h.Update(key(10), v, 0))
	if has(h, 0) {
		t.Error("LookupAll kept the oldest key alive")
	}
}

func TestLRUEvictsOldestUnreferenced(t *testing.T) {
	h := NewLRUHash(4, 4, 3, 0, 1)
	v := make([]byte, 4)
	for i := range uint32(3) {
		mustPut(t, h.Update(key(i), v, 0))
	}
	h.Lookup(key(0))
	mustPut(t, h.Update(key(10), v, 0)) // evicts 1, the oldest without a reference
	if !has(h, 0) || has(h, 1) || !has(h, 2) || !has(h, 10) {
		t.Errorf("keys = %v, want 0 2 10", h.Keys())
	}
}

func TestLRUAllReferencedStillEvicts(t *testing.T) {
	h := NewLRUHash(4, 4, 3, 0, 1)
	v := make([]byte, 4)
	for i := range uint32(3) {
		mustPut(t, h.Update(key(i), v, 0))
		h.Lookup(key(i))
	}
	if err := h.Update(key(10), v, 0); err != nil {
		t.Fatal(err)
	}
	if h.Len() != 3 || !has(h, 10) {
		t.Errorf("keys = %v", h.Keys())
	}
}

func TestLRUInPlaceUpdateAndAliasing(t *testing.T) {
	h := NewLRUHash(4, 4, 2, 0, 1)
	mustPut(t, h.Update(key(1), []byte{1, 1, 1, 1}, 0))
	p := h.Lookup(key(1))
	mustPut(t, h.Update(key(1), []byte{2, 2, 2, 2}, 0))
	if p[0] != 2 {
		t.Error("existing value is not updated in place")
	}
	if cap(p) != 4 {
		t.Errorf("cap = %d", cap(p))
	}
	mustPut(t, h.Update(key(2), []byte{3, 3, 3, 3}, 0))
	mustPut(t, h.Update(key(3), []byte{4, 4, 4, 4}, 0)) // evicts key 1, after its second chance
	mustPut(t, h.Update(key(4), []byte{5, 5, 5, 5}, 0))
	p[0] = 9 // an evicted value stays valid, detached
	if h.Len() != 2 {
		t.Errorf("map holds %d entries, capacity 2", h.Len())
	}
	if v := h.Peek(key(1)); v != nil && v[0] == 9 {
		t.Error("a write through a detached value reached the map")
	}
}

// TestLRUNoCommonLists checks that with one list per CPU a CPU evicts only
// from its own list.
func TestLRUNoCommonLists(t *testing.T) {
	h := NewLRUPerCPUHash(4, 4, 4, FlagNoCommonLRU, 2) // two lists of two
	v := make([]byte, 4)
	for _, e := range []struct {
		k   uint32
		cpu uint32
	}{{1, 0}, {2, 0}, {3, 1}, {4, 1}} {
		if err := h.UpdateCPU(key(e.k), v, e.cpu, 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.UpdateCPU(key(5), v, 0, 0); err != nil {
		t.Fatal(err)
	}
	if has(h, 1) || !has(h, 2) || !has(h, 3) || !has(h, 4) || !has(h, 5) {
		t.Errorf("keys = %v, want 2 3 4 5", h.Keys())
	}
	// A key found through any CPU, and updated from another CPU, stays in
	// its list.
	if err := h.UpdateCPU(key(2), v, 1, UpdateExist); err != nil {
		t.Fatal(err)
	}
	if err := h.UpdateCPU(key(6), v, 1, 0); err != nil {
		t.Fatal(err)
	}
	if !has(h, 2) || h.Len() != 4 {
		t.Errorf("keys = %v", h.Keys())
	}
}

func TestLRUPerCPUNewKeyZeroOnOtherCPUs(t *testing.T) {
	h := NewLRUPerCPUHash(4, 4, 2, 0, 2)
	mustPut(t, h.UpdateCPU(key(1), []byte{1, 1, 1, 1}, 1, 0))
	if got := h.LookupAll(key(1)); !bytes.Equal(got, []byte{0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 0, 0, 0, 0}) {
		t.Errorf("LookupAll = %v", got)
	}
}

func TestLRUConstructorPanics(t *testing.T) {
	for name, f := range map[string]func(){
		"zero entries": func() { NewLRUHash(4, 4, 0, 0, 1) },
		"zero key":     func() { NewLRUHash(0, 4, 1, 0, 1) },
		"zero value":   func() { NewLRUHash(4, 0, 1, 0, 1) },
		"zero cpus":    func() { NewLRUPerCPUHash(4, 4, 1, 0, 0) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: no panic", name)
				}
			}()
			f()
		}()
	}
}

func TestLRUConcurrent(t *testing.T) {
	for name, m := range lruMaps() {
		t.Run(name, func(t *testing.T) {
			var wg sync.WaitGroup
			for g := range 4 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					v := []byte{byte(g), 0, 0, 0}
					for i := range 1000 {
						k := key(uint32(i%13 + g))
						_ = m.Update(k, v, UpdateAny)
						_ = m.Lookup(k)
						if i%5 == 0 {
							_ = m.Delete(k)
						}
						for range m.(keyed).All() {
							break
						}
					}
				}()
			}
			wg.Wait()
			if n := lruLen(m); n > int(m.MaxEntries()) {
				t.Errorf("%d entries, max %d", n, m.MaxEntries())
			}
		})
	}
}
