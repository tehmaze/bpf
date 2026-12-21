package ebpf

import (
	"encoding/binary"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// A timer test value is 32 bytes: a counter at 0, the struct bpf_timer at 8,
// and a word at 24 where the callback leaves what it saw.
const (
	tvSize     = 32
	tvTimerOff = 8
)

// timerClock is a clock that a test moves by hand.
type timerClock struct{ now atomic.Uint64 }

func (c *timerClock) helpers() *HelperSet {
	return DefaultHelpers(WithClock(c.now.Load))
}

type timerStep struct {
	op    string // init, cb, start, cancel
	a, b  int32  // clock; ns and flags
	label string // callback label for cb
}

// stepProg builds a program that looks up key of map 0, runs one timer helper
// on the timer of its value and returns the helper's result. The callbacks
// are:
//
//	count    value[0]++
//	key      value[24] = key
//	rearm    value[0]++, then bpf_timer_start(timer, 0, 0)
//	cancel   value[24] = bpf_timer_cancel(timer)
//	fail     a load from address 0
//	host     value[24] = host helper (id hostHelper)
func stepProg(key int32, s timerStep) []Instruction {
	var a Assembler
	a.Emit(
		st(SizeW, R10, -4, key),
		ldMap(R1, 0),
		movX(R2, R10),
		alu64K(ALUAdd, R2, -4),
		callH(HelperMapLookupElem),
		jmpK(JumpNE, R0, 0, 2),
		movK(R0, -999),
		exit(),
		movX(R1, R0),
		alu64K(ALUAdd, R1, tvTimerOff),
	)
	switch s.op {
	case "init":
		a.Emit(ldMap(R2, 0), movK(R3, s.a), callH(HelperTimerInit))
	case "cb":
		a.LdFunc(R2, s.label)
		a.Emit(callH(HelperTimerSetCallback))
	case "start":
		a.Emit(movK(R2, s.a), movK(R3, s.b), callH(HelperTimerStart))
	case "cancel":
		a.Emit(callH(HelperTimerCancel))
	}
	a.Emit(exit())
	a.Label("count")
	a.Emit(ldx(SizeDW, R4, R3, 0), alu64K(ALUAdd, R4, 1), stx(SizeDW, R3, R4, 0), movK(R0, 0), exit())
	a.Label("key")
	a.Emit(ldx(SizeW, R4, R2, 0), stx(SizeDW, R3, R4, 24), movK(R0, 0), exit())
	a.Label("rearm")
	a.Emit(ldx(SizeDW, R4, R3, 0), alu64K(ALUAdd, R4, 1), stx(SizeDW, R3, R4, 0),
		movX(R1, R3), alu64K(ALUAdd, R1, tvTimerOff), movK(R2, 0), movK(R3, 0), callH(HelperTimerStart), movK(R0, 0), exit())
	a.Label("cancel")
	a.Emit(movX(R6, R3), movX(R1, R3), alu64K(ALUAdd, R1, tvTimerOff), callH(HelperTimerCancel), stx(SizeDW, R6, R0, 24), movK(R0, 0), exit())
	a.Label("fail")
	a.Emit(movK(R1, 0), ldx(SizeDW, R0, R1, 0), exit())
	a.Label("host")
	a.Emit(movX(R6, R3), callH(hostHelper), stx(SizeDW, R6, R0, 24), movK(R0, 0), exit())
	insns, err := a.Assemble()
	if err != nil {
		panic(err)
	}
	return insns
}

const hostHelper int32 = 3000

type timerEnv struct {
	t     *testing.T
	m     maps.Map
	tm    *Timers
	clock *timerClock
	set   *HelperSet
}

func newTimerEnv(t *testing.T, m maps.Map) *timerEnv {
	t.Helper()
	e := &timerEnv{t: t, m: m, tm: NewTimers(), clock: &timerClock{}}
	e.set = e.clock.helpers()
	e.set.Register(hostHelper, func(*Call) (uint64, error) { return 0, nil })
	return e
}

func (e *timerEnv) vm(insns []Instruction) *VM {
	e.t.Helper()
	vm, err := New(insns, WithMaps(e.m), WithHelpers(e.set), WithTimers(e.tm))
	if err != nil {
		e.t.Fatal(err)
	}
	return vm
}

// step runs one timer helper on the element key and returns its result.
func (e *timerEnv) step(key int32, s timerStep) uint64 {
	e.t.Helper()
	r, err := e.vm(stepProg(key, s)).Run(nil)
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

// arm makes the timer of element key fire count (or another callback) after ns.
func (e *timerEnv) arm(key int32, cb string, ns int32) {
	e.t.Helper()
	for _, s := range []timerStep{{op: "init", a: clockMonotonic}, {op: "cb", label: cb}, {op: "start", a: ns}} {
		if r := e.step(key, s); r != 0 {
			e.t.Fatalf("%s = %#x", s.op, r)
		}
	}
}

func (e *timerEnv) word(key uint32, off int) uint64 {
	return binary.LittleEndian.Uint64(e.m.Lookup(binary.LittleEndian.AppendUint32(nil, key))[off:])
}

func newTimerArray(n uint32) *maps.Array {
	return maps.NewArray(tvSize, n, maps.WithTimer(tvTimerOff))
}

func TestTimerHelperErrnos(t *testing.T) {
	cb := timerStep{op: "cb", label: "count"}
	tests := []struct {
		name  string
		setup []timerStep
		do    timerStep
		want  uint64
	}{
		{"init monotonic", nil, timerStep{op: "init", a: clockMonotonic}, 0},
		{"init realtime", nil, timerStep{op: "init", a: clockRealtime}, 0},
		{"init boottime", nil, timerStep{op: "init", a: clockBoottime}, 0},
		{"init bad clock", nil, timerStep{op: "init", a: 2}, negE(eINVAL)},
		{"init clock above max", nil, timerStep{op: "init", a: 17}, negE(eINVAL)},
		{"init twice", []timerStep{{op: "init", a: 1}}, timerStep{op: "init", a: 1}, negE(eBUSY)},
		{"init twice with a bad clock", []timerStep{{op: "init", a: 1}}, timerStep{op: "init", a: 2}, negE(eINVAL)},
		{"set callback before init", nil, cb, negE(eINVAL)},
		{"set callback", []timerStep{{op: "init", a: 1}}, cb, 0},
		{"start before init", nil, timerStep{op: "start", a: 1}, negE(eINVAL)},
		{"start before callback", []timerStep{{op: "init", a: 1}}, timerStep{op: "start", a: 1}, negE(eINVAL)},
		{"start", []timerStep{{op: "init", a: 1}, cb}, timerStep{op: "start", a: 1}, 0},
		{"start absolute", []timerStep{{op: "init", a: 1}, cb}, timerStep{op: "start", a: 1, b: timerAbs}, 0},
		{"start cpu pin", []timerStep{{op: "init", a: 1}, cb}, timerStep{op: "start", a: 1, b: timerCPUPin}, 0},
		{"start bad flags", []timerStep{{op: "init", a: 1}, cb}, timerStep{op: "start", a: 1, b: 4}, negE(eINVAL)},
		{"start bad flags before init", nil, timerStep{op: "start", a: 1, b: 8}, negE(eINVAL)},
		{"cancel before init", nil, timerStep{op: "cancel"}, negE(eINVAL)},
		{"cancel without callback", []timerStep{{op: "init", a: 1}}, timerStep{op: "cancel"}, 0},
		{"cancel inactive", []timerStep{{op: "init", a: 1}, cb}, timerStep{op: "cancel"}, 0},
		{"cancel armed", []timerStep{{op: "init", a: 1}, cb, {op: "start", a: 5}}, timerStep{op: "cancel"}, 1},
		{"cancel twice", []timerStep{{op: "init", a: 1}, cb, {op: "start", a: 5}, {op: "cancel"}}, timerStep{op: "cancel"}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTimerEnv(t, newTimerArray(1))
			for _, s := range tt.setup {
				if r := e.step(0, s); r != 0 && s.op != "cancel" {
					t.Fatalf("setup %s = %#x", s.op, r)
				}
			}
			if got := e.step(0, tt.do); got != tt.want {
				t.Errorf("= %#x, want %#x", got, tt.want)
			}
		})
	}
}

func TestTimerFires(t *testing.T) {
	e := newTimerEnv(t, newTimerArray(2))
	e.clock.now.Store(1000)
	e.arm(1, "key", 500)
	if n, ok := e.tm.Next(); !ok || n != 1500 || e.tm.Len() != 1 {
		t.Errorf("Next = %d, %v, Len = %d", n, ok, e.tm.Len())
	}
	if n, err := e.tm.Advance(1499, nil); n != 0 || err != nil {
		t.Fatalf("Advance(1499) = %d, %v", n, err)
	}
	if n, err := e.tm.Advance(1500, nil); n != 1 || err != nil {
		t.Fatalf("Advance(1500) = %d, %v", n, err)
	}
	if got := e.word(1, 24); got != 1 {
		t.Errorf("the callback saw key %d, want 1", got)
	}
	if n, err := e.tm.Advance(9999, nil); n != 0 || err != nil || e.tm.Len() != 0 {
		t.Errorf("a timer fired twice: %d, %v, Len %d", n, err, e.tm.Len())
	}
	if _, ok := e.tm.Next(); ok {
		t.Error("Next reports a timer when none is armed")
	}
}

func TestTimerAbsolute(t *testing.T) {
	e := newTimerEnv(t, newTimerArray(1))
	e.clock.now.Store(1_000_000)
	for _, s := range []timerStep{{op: "init", a: clockMonotonic}, {op: "cb", label: "count"}, {op: "start", a: 2000, b: timerAbs}} {
		e.step(0, s)
	}
	if n, ok := e.tm.Next(); !ok || n != 2000 {
		t.Errorf("deadline = %d, want the absolute 2000", n)
	}
	if n, _ := e.tm.Advance(2000, nil); n != 1 || e.word(0, 0) != 1 {
		t.Errorf("fired %d, counter %d", n, e.word(0, 0))
	}
}

func TestTimerFiresByDeadline(t *testing.T) {
	e := newTimerEnv(t, newTimerArray(4))
	e.arm(2, "count", 10)
	e.arm(0, "count", 30)
	e.arm(3, "count", 10)
	e.arm(1, "count", 20)
	for i, step := range []struct {
		now  uint64
		want []uint32
	}{{10, []uint32{2, 3}}, {20, []uint32{1}}, {30, []uint32{0}}} {
		n, err := e.tm.Advance(step.now, nil)
		if err != nil || n != len(step.want) {
			t.Fatalf("step %d: Advance = %d, %v", i, n, err)
		}
		for _, k := range step.want {
			if e.word(k, 0) != 1 {
				t.Errorf("step %d: element %d did not fire", i, k)
			}
		}
	}
}

// TestTimerSameAdvanceOrder checks the order inside one Advance: earliest
// deadline first, ties in arming order. Each callback takes the next number
// of a sequence kept in element 0 of a second map.
func TestTimerSameAdvanceOrder(t *testing.T) {
	seq := maps.NewArray(8, 1)
	// stepProg's callbacks do not reach a second map, so each element gets
	// a program that arms its own timer with a callback that takes the
	// next number of the sequence.
	cbInsns := func(key int32) []Instruction {
		var b Assembler
		b.Emit(
			st(SizeW, R10, -4, key),
			ldMap(R1, 0),
			movX(R2, R10),
			alu64K(ALUAdd, R2, -4),
			callH(HelperMapLookupElem),
			jmpK(JumpNE, R0, 0, 2),
			movK(R0, -999),
			exit(),
			movX(R6, R0),
			movX(R1, R0),
			alu64K(ALUAdd, R1, tvTimerOff),
			ldMap(R2, 0),
			movK(R3, clockMonotonic),
			callH(HelperTimerInit),
		)
		b.Emit(movX(R1, R6), alu64K(ALUAdd, R1, tvTimerOff))
		b.LdFunc(R2, "cb")
		b.Emit(callH(HelperTimerSetCallback), movX(R1, R6), alu64K(ALUAdd, R1, tvTimerOff), movK(R2, int32(10*(4-key)/10)), movK(R3, 0), callH(HelperTimerStart), movK(R0, 0), exit())
		b.Label("cb")
		b.Emit(
			st(SizeW, R10, -4, 0),
			movX(R6, R3),
			ldMap(R1, 1),
			movX(R2, R10),
			alu64K(ALUAdd, R2, -4),
			callH(HelperMapLookupElem),
			ldx(SizeDW, R4, R0, 0),
			alu64K(ALUAdd, R4, 1),
			stx(SizeDW, R0, R4, 0),
			stx(SizeDW, R6, R4, 24),
			movK(R0, 0),
			exit(),
		)
		out, err := b.Assemble()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	vals := newTimerArray(4)
	tm := NewTimers()
	clock := &timerClock{}
	// Deadlines by key in ns: 0 -> 4, 1 -> 3, 2 -> 2, 3 -> 1.
	for _, key := range []int32{0, 1, 2, 3} {
		vm, err := New(cbInsns(key), WithMaps(vals, seq), WithHelpers(clock.helpers()), WithTimers(tm))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := vm.Run(nil); err != nil {
			t.Fatal(err)
		}
	}
	// Re-arm element 1 to tie with element 2 (2 ns): it is armed later.
	set := clock.helpers()
	set.Register(hostHelper, func(*Call) (uint64, error) { return 0, nil })
	vm, err := New(stepProg(1, timerStep{op: "start", a: 2}), WithMaps(vals), WithHelpers(set), WithTimers(tm))
	if err != nil {
		t.Fatal(err)
	}
	if r, err := vm.Run(nil); err != nil || r != 0 {
		t.Fatal(r, err)
	}
	if n, err := tm.Advance(100, nil); n != 4 || err != nil {
		t.Fatalf("Advance = %d, %v", n, err)
	}
	// Order: key 3 (1), key 2 (2), key 1 (2, armed later), key 0 (4).
	want := map[uint32]uint64{3: 1, 2: 2, 1: 3, 0: 4}
	for k, w := range want {
		if got := binary.LittleEndian.Uint64(vals.Get(k)[24:]); got != w {
			t.Errorf("element %d ran as number %d, want %d", k, got, w)
		}
	}
}

func TestTimerRearmWaitsForNextAdvance(t *testing.T) {
	e := newTimerEnv(t, newTimerArray(1))
	e.arm(0, "rearm", 5)
	for i := 1; i <= 3; i++ {
		n, err := e.tm.Advance(100, nil)
		if n != 1 || err != nil {
			t.Fatalf("Advance %d = %d, %v, want one callback", i, n, err)
		}
		if got := e.word(0, 0); got != uint64(i) {
			t.Errorf("counter after Advance %d = %d", i, got)
		}
	}
	if e.tm.Len() != 1 {
		t.Errorf("the timer is not armed again: Len = %d", e.tm.Len())
	}
}

func TestTimerCancelInOwnCallback(t *testing.T) {
	e := newTimerEnv(t, newTimerArray(1))
	e.arm(0, "cancel", 5)
	if n, err := e.tm.Advance(5, nil); n != 1 || err != nil {
		t.Fatalf("Advance = %d, %v", n, err)
	}
	if got := e.word(0, 24); got != negE(eDEADLK) {
		t.Errorf("cancel in the callback = %#x, want -EDEADLK", got)
	}
}

func TestTimerCancelBeforeFiring(t *testing.T) {
	e := newTimerEnv(t, newTimerArray(1))
	e.arm(0, "count", 5)
	if r := e.step(0, timerStep{op: "cancel"}); r != 1 {
		t.Fatalf("cancel = %d, want 1", r)
	}
	if n, err := e.tm.Advance(100, nil); n != 0 || err != nil || e.word(0, 0) != 0 {
		t.Errorf("a cancelled timer fired: %d, %v", n, err)
	}
	// Cancel dropped the callback: start fails until it is set again.
	if r := e.step(0, timerStep{op: "start", a: 5}); r != negE(eINVAL) {
		t.Fatalf("start after cancel = %#x, want -EINVAL", r)
	}
	for _, s := range []timerStep{{op: "cb", label: "count"}, {op: "start", a: 5}} {
		if r := e.step(0, s); r != 0 {
			t.Fatalf("%s = %#x", s.op, r)
		}
	}
	if n, _ := e.tm.Advance(100, nil); n != 1 {
		t.Errorf("fired %d, want 1", n)
	}
}

func TestTimerStartMovesDeadline(t *testing.T) {
	e := newTimerEnv(t, newTimerArray(1))
	e.arm(0, "count", 5)
	e.step(0, timerStep{op: "start", a: 50})
	if e.tm.Len() != 1 {
		t.Errorf("Len = %d, want 1", e.tm.Len())
	}
	if n, _ := e.tm.Advance(10, nil); n != 0 {
		t.Errorf("the old deadline fired")
	}
	if n, _ := e.tm.Advance(50, nil); n != 1 {
		t.Errorf("the new deadline did not fire")
	}
}

func TestTimerFailureDoesNotStopOthers(t *testing.T) {
	e := newTimerEnv(t, newTimerArray(3))
	e.arm(0, "count", 1)
	e.arm(1, "fail", 2)
	e.arm(2, "fail", 3)
	n, err := e.tm.Advance(10, nil)
	if n != 3 {
		t.Errorf("fired %d, want 3", n)
	}
	if err == nil {
		t.Fatal("no error")
	}
	var joined interface{ Unwrap() []error }
	if !errors.As(err, &joined) || len(joined.Unwrap()) != 2 || !errors.Is(err, bpf.ErrOutOfBounds) {
		t.Errorf("error = %v, want two joined out-of-bounds errors", err)
	}
	if e.word(0, 0) != 1 {
		t.Error("the callback before the failures did not run")
	}
}

func TestTimerAdvanceNotReentrant(t *testing.T) {
	e := newTimerEnv(t, newTimerArray(1))
	var inner error
	e.set.Register(hostHelper, func(*Call) (uint64, error) {
		_, inner = e.tm.Advance(1<<62, nil)
		return 7, nil
	})
	e.arm(0, "host", 1)
	if n, err := e.tm.Advance(10, nil); n != 1 || err != nil {
		t.Fatalf("Advance = %d, %v", n, err)
	}
	if !errors.Is(inner, ErrAdvanceBusy) {
		t.Errorf("Advance from a callback = %v, want ErrAdvanceBusy", inner)
	}
	if e.word(0, 24) != 7 {
		t.Error("the callback did not finish")
	}
	if n, err := e.tm.Advance(10, nil); n != 0 || err != nil {
		t.Errorf("Advance after = %d, %v", n, err)
	}
}

func TestTimerElementRemovalCancels(t *testing.T) {
	key := func(i uint32) []byte { return binary.LittleEndian.AppendUint32(nil, i) }
	val := make([]byte, tvSize)
	tests := []struct {
		name string
		m    maps.Map
		do   func(m maps.Map) error
		want int // timers left armed
	}{
		{"hash delete", maps.NewHash(4, tvSize, 4, maps.WithTimer(tvTimerOff)), func(m maps.Map) error { return m.Delete(key(0)) }, 0},
		{"hash update", maps.NewHash(4, tvSize, 4, maps.WithTimer(tvTimerOff)), func(m maps.Map) error { return m.Update(key(0), val, maps.UpdateAny) }, 0},
		{"hash update with lock flag", maps.NewHash(4, tvSize, 4, maps.WithTimer(tvTimerOff), maps.WithSpinLock(0)), func(m maps.Map) error { return m.Update(key(0), val, maps.FlagLock) }, 1},
		{"hash other key", maps.NewHash(4, tvSize, 4, maps.WithTimer(tvTimerOff)), func(m maps.Map) error { return m.Update(key(1), val, maps.UpdateAny) }, 1},
		{"lru delete", maps.NewLRUHash(4, tvSize, 4, 0, 1, maps.WithTimer(tvTimerOff)), func(m maps.Map) error { return m.Delete(key(0)) }, 0},
		{"lru update", maps.NewLRUHash(4, tvSize, 4, 0, 1, maps.WithTimer(tvTimerOff)), func(m maps.Map) error { return m.Update(key(0), val, maps.UpdateAny) }, 0},
		{"lru eviction", maps.NewLRUHash(4, tvSize, 1, 0, 1, maps.WithTimer(tvTimerOff)), func(m maps.Map) error { return m.Update(key(1), val, maps.UpdateAny) }, 0},
		{"array update", newTimerArray(1), func(m maps.Map) error { return m.Update(key(0), val, maps.UpdateAny) }, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.m.Update(key(0), val, maps.UpdateAny); err != nil && tt.m.Type() != maps.TypeArray {
				t.Fatal(err)
			}
			e := newTimerEnv(t, tt.m)
			e.arm(0, "count", 5)
			if err := tt.do(tt.m); err != nil {
				t.Fatal(err)
			}
			if got := e.tm.Len(); got != tt.want {
				t.Errorf("armed timers = %d, want %d", got, tt.want)
			}
			n, err := e.tm.Advance(100, nil)
			if err != nil || n != tt.want {
				t.Errorf("Advance = %d, %v, want %d", n, err, tt.want)
			}
			// After a removal the element, if it is back, has a fresh timer.
			if tt.want == 0 {
				if err := tt.m.Update(key(0), val, maps.UpdateAny); err != nil {
					t.Fatal(err)
				}
				if r := e.step(0, timerStep{op: "start", a: 1}); r != negE(eINVAL) {
					t.Errorf("start on a fresh element = %#x, want -EINVAL", r)
				}
				if r := e.step(0, timerStep{op: "init", a: 1}); r != 0 {
					t.Errorf("init on a fresh element = %#x", r)
				}
			}
		})
	}
}

func TestTimerHashKeyInCallback(t *testing.T) {
	h := maps.NewHash(4, tvSize, 4, maps.WithTimer(tvTimerOff))
	if err := h.Update([]byte{7, 0, 0, 0}, make([]byte, tvSize), maps.UpdateAny); err != nil {
		t.Fatal(err)
	}
	e := newTimerEnv(t, h)
	e.arm(7, "key", 1)
	if n, err := e.tm.Advance(1, nil); n != 1 || err != nil {
		t.Fatalf("Advance = %d, %v", n, err)
	}
	if got := binary.LittleEndian.Uint64(h.Lookup([]byte{7, 0, 0, 0})[24:]); got != 7 {
		t.Errorf("the callback saw key %d, want 7", got)
	}
}

func TestTimerWithoutTimersIsRefused(t *testing.T) {
	m := newTimerArray(1)
	for _, id := range []int32{HelperTimerInit, HelperTimerSetCallback, HelperTimerStart, HelperTimerCancel} {
		insns := prog(movK(R1, 0), callH(id), exit())
		if _, err := New(insns, WithMaps(m)); !errors.Is(err, ErrNoTimers) {
			t.Errorf("helper %d: New = %v, want ErrNoTimers", id, err)
		}
		if err := Validate(insns); !errors.Is(err, ErrNoTimers) {
			t.Errorf("helper %d: Validate = %v, want ErrNoTimers", id, err)
		}
		if _, err := New(insns, WithMaps(m), WithTimers(NewTimers())); err != nil {
			t.Errorf("helper %d with timers: %v", id, err)
		}
	}
}

// TestTimerOwnHelperIsNotRefused checks that the refusal without a timer
// table is for the package's own helpers only: a host helper registered under
// a timer helper's number runs, also when it wraps the package's helper.
func TestTimerOwnHelperIsNotRefused(t *testing.T) {
	for _, id := range []int32{HelperTimerInit, HelperTimerSetCallback, HelperTimerStart, HelperTimerCancel} {
		h := DefaultHelpers()
		builtin, _ := h.Lookup(id)
		h.Register(id, func(c *Call) (uint64, error) { return 0, nil })
		insns := prog(movK(R1, 0), callH(id), exit())
		if _, err := New(insns, WithHelpers(h)); err != nil {
			t.Errorf("helper %d of the host: %v", id, err)
		}

		h = DefaultHelpers()
		h.Register(id, func(c *Call) (uint64, error) { return builtin(c) })
		if _, err := New(insns, WithHelpers(h)); err != nil {
			t.Errorf("helper %d wrapped by the host: %v", id, err)
		}
	}
}

func TestTimerKernelGate(t *testing.T) {
	m := newTimerArray(1)
	insns := prog(movK(R1, 0), callH(HelperTimerCancel), exit())
	for _, v := range []bpf.KernelVersion{{Major: 5, Minor: 4}, {Major: 5, Minor: 14}} {
		if _, err := New(insns, WithMaps(m), WithTimers(NewTimers()), WithKernel(v)); !errors.Is(err, ErrUnsupportedByKernel) {
			t.Errorf("kernel %v: %v, want ErrUnsupportedByKernel", v, err)
		}
	}
	for _, v := range []bpf.KernelVersion{{Major: 5, Minor: 15}, {Major: 6, Minor: 6}} {
		if _, err := New(insns, WithMaps(m), WithTimers(NewTimers()), WithKernel(v)); err != nil {
			t.Errorf("kernel %v: %v", v, err)
		}
	}
}

func TestTimerBadPointer(t *testing.T) {
	m := newTimerArray(1)
	vm, err := New(prog(movX(R1, R10), alu64K(ALUAdd, R1, -16), callH(HelperTimerCancel), exit()), WithMaps(m), WithTimers(NewTimers()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vm.Run(nil); !errors.Is(err, bpf.ErrInvalidProgram) {
		t.Errorf("a timer on the stack: %v, want ErrInvalidProgram", err)
	}
}

func TestTimerConcurrent(t *testing.T) {
	const keys = 8
	e := newTimerEnv(t, newTimerArray(keys))
	var fired atomic.Int64
	var wg sync.WaitGroup
	for k := range int32(keys) {
		e.step(k, timerStep{op: "init", a: clockMonotonic})
		e.step(k, timerStep{op: "cb", label: "count"})
	}
	starts := make([]*VM, keys)
	for k := range int32(keys) {
		starts[k] = e.vm(stepProg(k, timerStep{op: "start", a: 1}))
	}
	for k := range keys {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				if _, err := starts[k].Run(nil); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			n, err := e.tm.Advance(^uint64(0)>>1, nil)
			if err != nil {
				t.Error(err)
				return
			}
			fired.Add(int64(n))
		}
	}()
	wg.Wait()
	close(stop)
	<-done
	n, _ := e.tm.Advance(^uint64(0)>>1, nil)
	fired.Add(int64(n))
	var counted uint64
	for k := range uint32(keys) {
		counted += e.word(k, 0)
	}
	if uint64(fired.Load()) != counted || counted == 0 {
		t.Errorf("Advance reported %d callbacks, the counters add up to %d", fired.Load(), counted)
	}
}
