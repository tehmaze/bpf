package ebpf

import (
	"encoding/binary"
	"errors"
	"sync"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// innerCounter returns a program that looks up the key in the outer map 0
// (r6 holds it), then key 0 in the inner map that this returns, adds 1 to
// the first u64 of the value and returns the new value. It returns 255 for an
// empty outer slot and 254 for a missing inner key.
func innerCounter(outerKey int32, read bool) []Instruction {
	last := movK(R0, 0)
	if read {
		last = ldx(SizeDW, R0, R0, 0)
	}
	return prog(
		st(SizeW, R10, -4, outerKey),
		st(SizeW, R10, -8, 0),
		ldMap(R1, 0),
		movX(R2, R10),
		alu64K(ALUAdd, R2, -4),
		callH(HelperMapLookupElem),
		jmpK(JumpNE, R0, 0, 2),
		movK(R0, 255),
		exit(),
		movX(R1, R0),
		movX(R2, R10),
		alu64K(ALUAdd, R2, -8),
		callH(HelperMapLookupElem),
		jmpK(JumpNE, R0, 0, 2),
		movK(R0, 254),
		exit(),
		movK(R1, 1),
		atomicOp(SizeDW, AtomicAdd, R0, R1, 0),
		last,
		exit(),
	)
}

func key4(n uint32) []byte { return binary.LittleEndian.AppendUint32(nil, n) }

func TestMapOfMapsLookup(t *testing.T) {
	tmpl := maps.Spec{Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1}
	for _, tt := range []struct {
		name  string
		outer func(t *testing.T) *maps.MapOfMaps
		key   []byte
	}{
		{"array", func(t *testing.T) *maps.MapOfMaps {
			o, err := maps.NewArrayOfMaps(tmpl, 4, 0)
			if err != nil {
				t.Fatal(err)
			}
			return o
		}, key4(2)},
		{"hash", func(t *testing.T) *maps.MapOfMaps {
			o, err := maps.NewHashOfMaps(4, tmpl, 4, 0)
			if err != nil {
				t.Fatal(err)
			}
			return o
		}, key4(2)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			outer := tt.outer(t)
			inner := maps.NewArray(8, 1)
			vm, err := New(innerCounter(2, true), WithMaps(outer))
			if err != nil {
				t.Fatal(err)
			}
			if r, err := vm.Run(nil); err != nil || r != 255 {
				t.Fatalf("empty slot: %d, %v; want 255", r, err)
			}
			if err := outer.Set(tt.key, inner); err != nil {
				t.Fatal(err)
			}
			for want := uint64(1); want <= 3; want++ {
				if r, err := vm.Run(nil); err != nil || r != want {
					t.Fatalf("run %d: %d, %v", want, r, err)
				}
			}
			if got := u64(inner.Get(0)); got != 3 {
				t.Errorf("inner counter = %d, want 3", got)
			}
			// Swapping the inner map is seen by the next run.
			other := maps.NewArray(8, 1)
			if err := outer.Set(tt.key, other); err != nil {
				t.Fatal(err)
			}
			if r, err := vm.Run(nil); err != nil || r != 1 || u64(inner.Get(0)) != 3 {
				t.Errorf("after swap: %d, %v, old %d", r, err, u64(inner.Get(0)))
			}
			if err := outer.Delete(tt.key); err != nil {
				t.Fatal(err)
			}
			if r, err := vm.Run(nil); err != nil || r != 255 {
				t.Errorf("after delete: %d, %v", r, err)
			}
		})
	}
}

func TestMapOfMapsInnerHash(t *testing.T) {
	// The inner map is a hash: the program inserts a key and reads it back.
	tmpl := maps.Spec{Type: maps.TypeHash, KeySize: 4, ValueSize: 8, MaxEntries: 4}
	outer, err := maps.NewArrayOfMaps(tmpl, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	inner := maps.NewHash(4, 8, 4)
	if err := outer.Set(key4(0), inner); err != nil {
		t.Fatal(err)
	}
	vm, err := New(prog(
		st(SizeW, R10, -4, 0),    // outer key
		st(SizeW, R10, -8, 7),    // inner key
		st(SizeDW, R10, -16, 42), // inner value
		ldMap(R1, 0),
		movX(R2, R10), alu64K(ALUAdd, R2, -4),
		callH(HelperMapLookupElem),
		jmpK(JumpEQ, R0, 0, 12),
		movX(R6, R0),
		movX(R1, R6),
		movX(R2, R10), alu64K(ALUAdd, R2, -8),
		movX(R3, R10), alu64K(ALUAdd, R3, -16),
		movK(R4, 0),
		callH(HelperMapUpdateElem),
		movX(R1, R6),
		movX(R2, R10), alu64K(ALUAdd, R2, -8),
		callH(HelperMapLookupElem),
		ldx(SizeDW, R0, R0, 0),
		exit(),
		movK(R0, 0),
		exit(),
	), WithMaps(outer))
	if err != nil {
		t.Fatal(err)
	}
	if r, err := vm.Run(nil); err != nil || r != 42 {
		t.Fatalf("run = %d, %v", r, err)
	}
	if v := inner.Lookup(key4(7)); v == nil || u64(v) != 42 {
		t.Errorf("inner value = %v", v)
	}
}

func TestMapOfMapsProgramCannotModify(t *testing.T) {
	outer, err := maps.NewArrayOfMaps(maps.Spec{Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1}, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	for name, helper := range map[string]int32{"update": HelperMapUpdateElem, "delete": HelperMapDeleteElem} {
		t.Run(name, func(t *testing.T) {
			vm, err := New(prog(
				st(SizeW, R10, -4, 0),
				st(SizeDW, R10, -16, 0),
				ldMap(R1, 0),
				movX(R2, R10), alu64K(ALUAdd, R2, -4),
				movX(R3, R10), alu64K(ALUAdd, R3, -16),
				movK(R4, 0),
				callH(helper),
				exit(),
			), WithMaps(outer))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := vm.Run(nil); !errors.Is(err, bpf.ErrInvalidProgram) {
				t.Errorf("run: %v, want ErrInvalidProgram", err)
			}
		})
	}
}

func TestMapOfMapsConcurrent(t *testing.T) {
	outer, err := maps.NewArrayOfMaps(maps.Spec{Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1}, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	inner := maps.NewArray(8, 1)
	if err := outer.Set(key4(0), inner); err != nil {
		t.Fatal(err)
	}
	vm, err := New(innerCounter(0, false), WithMaps(outer))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				if _, err := vm.Run(nil); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if got := u64(inner.Get(0)); got != 1600 {
		t.Errorf("counter = %d, want 1600", got)
	}
}
