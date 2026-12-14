package maps

import (
	"encoding/binary"
	"errors"
	"sync"
	"testing"
)

func key(i uint32) []byte { return binary.LittleEndian.AppendUint32(nil, i) }

func TestArray(t *testing.T) {
	a := NewArray(8, 4)
	if a.Type() != TypeArray || a.KeySize() != 4 || a.ValueSize() != 8 || a.MaxEntries() != 4 {
		t.Fatalf("metadata %v %d %d %d", a.Type(), a.KeySize(), a.ValueSize(), a.MaxEntries())
	}
	if v := a.Lookup(key(3)); len(v) != 8 || v[0] != 0 {
		t.Fatalf("fresh element = %v", v)
	}
	if a.Lookup(key(4)) != nil || a.Lookup([]byte{1}) != nil {
		t.Fatal("out of range lookup should be nil")
	}
	val := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	if err := a.Update(key(1), val, UpdateAny); err != nil {
		t.Fatal(err)
	}
	if err := a.Update(key(1), val, UpdateExist); err != nil {
		t.Fatal(err)
	}
	// Writes through the looked-up slice hit the storage.
	a.Lookup(key(1))[0] = 9
	if a.Get(1)[0] != 9 {
		t.Fatal("lookup does not alias storage")
	}
	// A slot cannot grow into its neighbour.
	if v := a.Lookup(key(1)); cap(v) != 8 {
		t.Fatalf("cap = %d", cap(v))
	}
	for _, tc := range []struct {
		name       string
		key, value []byte
		flags      uint64
		want       error
		errno      int
	}{
		{"noexist", key(1), val, UpdateNoExist, ErrKeyExist, 17},
		{"index", key(4), val, UpdateAny, ErrFull, 7},
		{"keysize", []byte{1}, val, UpdateAny, ErrInvalidKey, 22},
		{"valuesize", key(1), val[:3], UpdateAny, ErrInvalidValue, 22},
		{"flags", key(1), val, 3, ErrInvalidFlags, 22},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := a.Update(tc.key, tc.value, tc.flags)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if Errno(err) != tc.errno {
				t.Fatalf("errno = %d, want %d", Errno(err), tc.errno)
			}
		})
	}
	if err := a.Delete(key(0)); !errors.Is(err, ErrInvalidOperation) || Errno(err) != 22 {
		t.Fatalf("delete = %v", err)
	}
	n := 0
	for k, v := range a.All() {
		if binary.LittleEndian.Uint32(k) != uint32(n) || len(v) != 8 {
			t.Fatalf("bad element %d: %v %v", n, k, v)
		}
		n++
	}
	if n != 4 {
		t.Fatalf("iterated %d", n)
	}
	if err := a.Set(9, val); !errors.Is(err, ErrFull) {
		t.Fatal(err)
	}
}

func TestHash(t *testing.T) {
	h := NewHash(2, 4, 2)
	k1, k2, k3 := []byte{0, 1}, []byte{0, 2}, []byte{0, 3}
	v := []byte{1, 2, 3, 4}
	if h.Lookup(k1) != nil {
		t.Fatal("expected miss")
	}
	if err := h.Update(k1, v, UpdateExist); !errors.Is(err, ErrKeyNotExist) {
		t.Fatalf("exist on absent: %v", err)
	}
	if err := h.Update(k1, v, UpdateNoExist); err != nil {
		t.Fatal(err)
	}
	if err := h.Update(k1, v, UpdateNoExist); !errors.Is(err, ErrKeyExist) {
		t.Fatalf("noexist on present: %v", err)
	}
	if err := h.Update(k2, v, UpdateAny); err != nil {
		t.Fatal(err)
	}
	if err := h.Update(k3, v, UpdateAny); !errors.Is(err, ErrFull) || Errno(err) != 7 {
		t.Fatalf("full: %v", err)
	}
	// Overwriting an existing key in a full map works and is in place.
	p := h.Lookup(k1)
	if err := h.Update(k1, []byte{9, 9, 9, 9}, UpdateAny); err != nil {
		t.Fatal(err)
	}
	if p[0] != 9 {
		t.Fatal("update replaced the storage instead of writing in place")
	}
	p[1] = 7
	if h.Lookup(k1)[1] != 7 {
		t.Fatal("lookup does not alias storage")
	}
	if err := h.Update([]byte{1}, v, UpdateAny); !errors.Is(err, ErrInvalidKey) {
		t.Fatal(err)
	}
	if err := h.Update(k1, v[:1], UpdateAny); !errors.Is(err, ErrInvalidValue) {
		t.Fatal(err)
	}
	if err := h.Update(k1, v, 7); !errors.Is(err, ErrInvalidFlags) {
		t.Fatal(err)
	}
	if h.Lookup([]byte{1}) != nil {
		t.Fatal("bad key size lookup")
	}
	keys := h.Keys()
	if len(keys) != 2 || keys[0][1] != 1 || keys[1][1] != 2 || h.Len() != 2 {
		t.Fatalf("keys = %v", keys)
	}
	for k := range h.All() {
		if err := h.Delete(k); err != nil { // deleting while iterating is fine
			t.Fatal(err)
		}
	}
	if h.Len() != 0 {
		t.Fatal("not empty")
	}
	if err := h.Delete(k1); !errors.Is(err, ErrKeyNotExist) || Errno(err) != 2 {
		t.Fatalf("delete absent: %v", err)
	}
	if err := h.Delete([]byte{1}); !errors.Is(err, ErrInvalidKey) {
		t.Fatal(err)
	}
	// The slot freed by the delete is reusable.
	if err := h.Update(k3, v, UpdateNoExist); err != nil {
		t.Fatal(err)
	}
	// Stored values are copies.
	v[0] = 0x55
	if h.Lookup(k3)[0] == 0x55 {
		t.Fatal("value not copied")
	}
}

func TestProgArray(t *testing.T) {
	p := NewProgArray(2)
	if p.Type() != TypeProgArray || p.MaxEntries() != 2 || p.KeySize() != 4 || p.ValueSize() != 4 {
		t.Fatal("metadata")
	}
	if p.Get(0) != nil || p.Get(5) != nil || p.Lookup(key(0)) != nil {
		t.Fatal("empty array")
	}
	if err := p.Set(1, "prog"); err != nil {
		t.Fatal(err)
	}
	if p.Get(1) != "prog" {
		t.Fatal("get")
	}
	if err := p.Set(2, "x"); !errors.Is(err, ErrFull) {
		t.Fatal(err)
	}
	if err := p.Update(key(0), key(0), 0); !errors.Is(err, ErrInvalidOperation) {
		t.Fatal(err)
	}
	if err := p.Delete(key(1)); err != nil {
		t.Fatal(err)
	}
	if err := p.Delete(key(1)); !errors.Is(err, ErrKeyNotExist) {
		t.Fatal(err)
	}
	if err := p.Delete(key(2)); !errors.Is(err, ErrFull) {
		t.Fatal(err)
	}
	if err := p.Delete([]byte{1}); !errors.Is(err, ErrInvalidKey) {
		t.Fatal(err)
	}
}

func TestErrnoAndString(t *testing.T) {
	if Errno(nil) != 0 || Errno(errors.New("x")) != 22 {
		t.Fatal("errno")
	}
	if TypeHash.String() != "hash" || TypeCgrpStorage.String() != "cgrp_storage" || Type(99).String() != "Type(99)" {
		t.Fatal("string")
	}
	if TypeHash != 1 || TypeArray != 2 || TypeProgArray != 3 || TypeBloomFilter != 30 {
		t.Fatal("numbering")
	}
}

func TestConcurrent(t *testing.T) {
	h := NewHash(4, 8, 64)
	a := NewArray(8, 8)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 500 {
				k := key(uint32((g + i) % 32))
				v := make([]byte, 8)
				_ = h.Update(k, v, UpdateAny)
				h.Lookup(k)
				if i%3 == 0 {
					_ = h.Delete(k)
				}
				for range h.All() {
				}
				_ = a.Update(key(uint32(i%8)), v, UpdateAny)
				a.Lookup(key(uint32(i % 8)))
			}
		}()
	}
	wg.Wait()
}
