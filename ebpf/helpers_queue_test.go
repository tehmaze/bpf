package ebpf

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf/maps"
)

// pushProg pushes val with flags to map 0 and returns the helper's result.
func pushProg(val, flags int32) []Instruction {
	return prog(
		st(SizeW, R10, -4, val),
		ldMap(R1, 0),
		movX(R2, R10),
		alu64K(ALUAdd, R2, -4),
		movK(R3, flags),
		callH(HelperMapPushElem),
		exit(),
	)
}

// takeProg calls pop or peek on map 0 and returns the helper's error, or
// the value it stored when it succeeded.
func takeProg(helper int32) []Instruction {
	return prog(
		st(SizeW, R10, -4, 0),
		ldMap(R1, 0),
		movX(R2, R10),
		alu64K(ALUAdd, R2, -4),
		callH(helper),
		jmpK(JumpEQ, R0, 0, 1),
		exit(),
		ldx(SizeW, R0, R10, -4),
		exit(),
	)
}

// peekProg tests val in the Bloom filter in map 0.
func peekProg(val int32) []Instruction {
	return prog(
		st(SizeW, R10, -4, val),
		ldMap(R1, 0),
		movX(R2, R10),
		alu64K(ALUAdd, R2, -4),
		callH(HelperMapPeekElem),
		exit(),
	)
}

func runOn(t *testing.T, m maps.Map, insns []Instruction) uint64 {
	t.Helper()
	vm, err := New(insns, WithMaps(m))
	if err != nil {
		t.Fatal(err)
	}
	r, err := vm.Run(nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestQueueStackHelpers(t *testing.T) {
	for _, tt := range []struct {
		name string
		m    maps.Map
		pops []uint64 // after pushing 1, 2 and (replacing) 3
	}{
		{"queue", maps.NewQueue(4, 2), []uint64{2, 3}},
		{"stack", maps.NewStack(4, 2), []uint64{3, 2}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := runOn(t, tt.m, takeProg(HelperMapPopElem)); got != negE(2) {
				t.Errorf("pop of empty = %#x, want -ENOENT", got)
			}
			if got := runOn(t, tt.m, takeProg(HelperMapPeekElem)); got != negE(2) {
				t.Errorf("peek of empty = %#x, want -ENOENT", got)
			}
			steps := []struct {
				val, flags int32
				want       uint64
			}{
				{1, 0, 0}, {2, 0, 0}, {3, 0, negE(7)}, {3, 1, negE(22)}, {3, int32(maps.UpdateExist), 0},
			}
			for _, s := range steps {
				if got := runOn(t, tt.m, pushProg(s.val, s.flags)); got != s.want {
					t.Errorf("push %d flags %d = %#x, want %#x", s.val, s.flags, got, s.want)
				}
			}
			if got := runOn(t, tt.m, takeProg(HelperMapPeekElem)); got != tt.pops[0] {
				t.Errorf("peek = %d, want %d", got, tt.pops[0])
			}
			for _, want := range tt.pops {
				if got := runOn(t, tt.m, takeProg(HelperMapPopElem)); got != want {
					t.Errorf("pop = %d, want %d", got, want)
				}
			}
			if got := runOn(t, tt.m, takeProg(HelperMapPopElem)); got != negE(2) {
				t.Errorf("pop of drained = %#x, want -ENOENT", got)
			}
		})
	}
}

func TestBloomHelpers(t *testing.T) {
	b, err := maps.NewBloomFilter(4, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := runOn(t, b, peekProg(5)); got != negE(2) {
		t.Errorf("peek of absent = %#x, want -ENOENT", got)
	}
	if got := runOn(t, b, pushProg(5, 0)); got != 0 {
		t.Errorf("push = %#x", got)
	}
	if got := runOn(t, b, peekProg(5)); got != 0 {
		t.Errorf("peek of added = %#x, want 0", got)
	}
	if got := runOn(t, b, pushProg(6, 2)); got != negE(22) {
		t.Errorf("push with BPF_EXIST = %#x, want -EINVAL", got)
	}
	if got := runOn(t, b, takeProg(HelperMapPopElem)); got != negE(95) {
		t.Errorf("pop = %#x, want -EOPNOTSUPP", got)
	}
}

func TestQueueHelpersOnOtherMaps(t *testing.T) {
	a := maps.NewArray(4, 1)
	for name, insns := range map[string][]Instruction{
		"push": pushProg(1, 0), "pop": takeProg(HelperMapPopElem), "peek": takeProg(HelperMapPeekElem),
	} {
		if got := runOn(t, a, insns); got != negE(22) {
			t.Errorf("%s on an array = %#x, want -EINVAL", name, got)
		}
	}
}

func TestQueueHelperProtos(t *testing.T) {
	for id, name := range map[int32]string{87: "map_push_elem", 88: "map_pop_elem", 89: "map_peek_elem"} {
		p, ok := HelperPrototype(id)
		if !ok || p.Name != name || p.Args[0] != ArgConstMapPtr {
			t.Errorf("prototype %d = %+v, %v", id, p, ok)
		}
	}
}

// bpf_map_lookup_elem is refused by the kernel's verifier on a queue; the
// interpreter returns the oldest element, or NULL.
func TestLookupOnQueue(t *testing.T) {
	q := maps.NewQueue(4, 2)
	lookup := prog(
		st(SizeW, R10, -4, 0),
		ldMap(R1, 0),
		movX(R2, R10),
		alu64K(ALUAdd, R2, -4),
		callH(HelperMapLookupElem),
		jmpK(JumpEQ, R0, 0, 1),
		ldx(SizeW, R0, R0, 0),
		exit(),
	)
	if got := runOn(t, q, lookup); got != 0 {
		t.Errorf("lookup of empty = %d", got)
	}
	_ = q.Push([]byte{9, 0, 0, 0}, 0)
	if got := runOn(t, q, lookup); got != 9 {
		t.Errorf("lookup = %d, want 9", got)
	}
}

// The program of the loadcheck oracle: push 7 and 8, pop, peek, and return
// pop<<8 | peek.
func TestQueueStackProgram(t *testing.T) {
	push := func(v int32) []Instruction {
		return prog(
			st(SizeW, R10, -4, v), ldMap(R1, 0), movX(R2, R10), alu64K(ALUAdd, R2, -4), movK(R3, 0),
			callH(HelperMapPushElem),
		)
	}
	insns := prog(
		push(7), push(8),
		st(SizeW, R10, -8, 0), ldMap(R1, 0), movX(R2, R10), alu64K(ALUAdd, R2, -8), callH(HelperMapPopElem),
		st(SizeW, R10, -12, 0), ldMap(R1, 0), movX(R2, R10), alu64K(ALUAdd, R2, -12), callH(HelperMapPeekElem),
		ldx(SizeW, R6, R10, -8), alu64K(ALULsh, R6, 8), ldx(SizeW, R0, R10, -12), alu64X(ALUOr, R0, R6),
		exit(),
	)
	for _, tt := range []struct {
		m    maps.Map
		want uint64
	}{
		{maps.NewQueue(4, 4), 7<<8 | 8},
		{maps.NewStack(4, 4), 8<<8 | 7},
	} {
		if got := runOn(t, tt.m, insns); got != tt.want {
			t.Errorf("%v: returned %#x, want %#x", tt.m.Type(), got, tt.want)
		}
	}
}
