package maps

import (
	"encoding/binary"
	"errors"
	"testing"
)

func TestBloomCreate(t *testing.T) {
	tests := []struct {
		extra  uint64
		hashes int
		ok     bool
	}{
		{0, 5, true}, {1, 1, true}, {3, 3, true}, {15, 15, true}, {16, 0, false}, {0x13, 0, false},
	}
	for _, tt := range tests {
		b, err := NewBloomFilter(8, 100, tt.extra)
		if (err == nil) != tt.ok {
			t.Errorf("map_extra %#x: err %v", tt.extra, err)
			continue
		}
		if err != nil {
			if !errors.Is(err, ErrInvalidFlags) {
				t.Errorf("map_extra %#x: %v", tt.extra, err)
			}
			continue
		}
		if b.Hashes() != tt.hashes {
			t.Errorf("map_extra %#x: %d hashes, want %d", tt.extra, b.Hashes(), tt.hashes)
		}
	}
	if _, err := NewBloomFilter(0, 1, 0); err == nil {
		t.Error("zero value size accepted")
	}
	if _, err := NewBloomFilter(1, 0, 0); err == nil {
		t.Error("zero max entries accepted")
	}
	if _, err := NewBloomFilter(1, 1<<31, 15); err == nil {
		t.Error("oversized filter accepted")
	}
}

func TestBloomNoFalseNegatives(t *testing.T) {
	for _, extra := range []uint64{0, 1, 3, 15} {
		b, err := NewBloomFilter(8, 1000, extra)
		if err != nil {
			t.Fatal(err)
		}
		val := func(i int) []byte { return binary.LittleEndian.AppendUint64(nil, uint64(i)*2654435761) }
		for i := range 1000 {
			if err := b.Update(nil, val(i), 0); err != nil {
				t.Fatal(err)
			}
		}
		for i := range 1000 {
			if err := b.Peek(val(i)); err != nil {
				t.Fatalf("extra %d: added value %d reported absent", extra, i)
			}
		}
		fp := 0
		for i := 1000; i < 11000; i++ {
			if b.Peek(val(i)) == nil {
				fp++
			}
		}
		if extra == 0 && fp > 600 { // 5 hashes: expect about 3%
			t.Errorf("false positive rate %d/10000 too high", fp)
		}
	}
}

func TestBloomOperations(t *testing.T) {
	b, _ := NewBloomFilter(4, 10, 0)
	if err := b.Peek(v(1)); !errors.Is(err, ErrKeyNotExist) || Errno(err) != 2 {
		t.Errorf("peek of empty filter: %v", err)
	}
	if err := b.Push(v(1), UpdateExist); !errors.Is(err, ErrInvalidFlags) {
		t.Errorf("push with flags: %v", err)
	}
	if err := b.Push([]byte{1}, 0); !errors.Is(err, ErrInvalidValue) {
		t.Errorf("short push: %v", err)
	}
	if err := b.Peek([]byte{1}); !errors.Is(err, ErrInvalidValue) {
		t.Errorf("short peek: %v", err)
	}
	if err := b.Update([]byte{1}, v(1), 0); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("update with key: %v", err)
	}
	if _, err := b.Pop(); Errno(err) != 524 {
		t.Errorf("pop: %v", err)
	}
	if err := b.Delete(nil); Errno(err) != 524 {
		t.Errorf("delete: %v", err)
	}
	if b.Lookup(nil) != nil || b.KeySize() != 0 || b.ValueSize() != 4 || b.MaxEntries() != 10 || b.Type() != TypeBloomFilter {
		t.Error("geometry")
	}
	// Overfilling is allowed.
	for i := range 100 {
		if err := b.Push(v(byte(i)), 0); err != nil {
			t.Fatal(err)
		}
	}
}
