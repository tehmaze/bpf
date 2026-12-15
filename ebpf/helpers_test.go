package ebpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

func callH(id int32) Instruction { return Instruction{Op: OpCall, Imm: id} }

func ldMap(dst Register, idx int32) Instruction {
	return Instruction{Op: OpLdImm64, Dst: dst, Src: PseudoMapFD, Imm: idx, Imm64: uint64(uint32(idx))}
}

func ldMapValue(dst Register, idx int32, off uint32) Instruction {
	return Instruction{Op: OpLdImm64, Dst: dst, Src: PseudoMapValue, Imm: idx, Imm64: uint64(off)<<32 | uint64(uint32(idx))}
}

func negE(errno int) uint64 { return uint64(-int64(errno)) }

// putStr stores a NUL-terminated string at fp+off, one byte at a time.
func putStr(off int16, s string) []Instruction {
	var out []Instruction
	for i := 0; i <= len(s); i++ {
		var b int32
		if i < len(s) {
			b = int32(s[i])
		}
		out = append(out, st(SizeB, R10, off+int16(i), b))
	}
	return out
}

// incr is a self-contained snippet that adds 1 to the first u64 of key 0 of
// map mapIdx, clobbering r0-r5. It is 9 slots.
func incr(mapIdx int32) []Instruction {
	return prog(
		st(SizeW, R10, -4, 0),
		ldMap(R1, mapIdx),
		movX(R2, R10),
		alu64K(ALUAdd, R2, -4),
		callH(HelperMapLookupElem),
		jmpK(JumpEQ, R0, 0, 2),
		movK(R1, 1),
		atomicOp(SizeDW, AtomicAdd, R0, R1, 0),
	)
}

func u64(b []byte) uint64 { return binary.LittleEndian.Uint64(b) }

func TestMapCounter(t *testing.T) {
	a := maps.NewArray(8, 1)
	vm, err := New(prog(incr(0), movK(R0, 7), exit()), WithMaps(a))
	if err != nil {
		t.Fatal(err)
	}
	for range 10 {
		if r, err := vm.Run(nil); err != nil || r != 7 {
			t.Fatalf("run = %d, %v", r, err)
		}
	}
	if got := u64(a.Get(0)); got != 10 {
		t.Fatalf("counter = %d, want 10", got)
	}
}

func TestMapCounterConcurrent(t *testing.T) {
	a := maps.NewArray(8, 1)
	vm, err := New(prog(incr(0), exit()), WithMaps(a))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 500 {
				if _, err := vm.Run(nil); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if got := u64(a.Get(0)); got != 4000 {
		t.Fatalf("counter = %d, want 4000", got)
	}
}

func TestMapValuePointerWrites(t *testing.T) {
	h := maps.NewHash(4, 16, 4)
	if err := h.Update([]byte{1, 0, 0, 0}, make([]byte, 16), 0); err != nil {
		t.Fatal(err)
	}
	// Lookup key 1, store a word, a byte and an immediate through the
	// pointer, then a fetch-add and cmpxchg; return the fetch-add result.
	p := prog(
		st(SizeW, R10, -4, 1),
		ldMap(R1, 0),
		movX(R2, R10),
		alu64K(ALUAdd, R2, -4),
		callH(HelperMapLookupElem),
		jmpK(JumpNE, R0, 0, 2),
		movK(R0, -1),
		exit(),
		movX(R6, R0),
		ld64(R1, 0x1122334455667788),
		stx(SizeDW, R6, R1, 0),
		st(SizeB, R6, 8, 0x5a),
		st(SizeW, R6, 12, 99),
		movK(R2, 5),
		atomicOp(SizeDW, AtomicAdd|AtomicFetch, R6, R2, 0), // r2 = old
		movX(R0, R2),
		exit(),
	)
	r, err := run(t, p, nil, WithMaps(h))
	if err != nil {
		t.Fatal(err)
	}
	if r != 0x1122334455667788 {
		t.Fatalf("fetch result %#x", r)
	}
	v := h.Lookup([]byte{1, 0, 0, 0})
	if u64(v) != 0x1122334455667788+5 || v[8] != 0x5a || binary.LittleEndian.Uint32(v[12:]) != 99 {
		t.Fatalf("value = %x", v)
	}
	// A pointer cannot run off the value.
	oob := prog(
		st(SizeW, R10, -4, 1), ldMap(R1, 0), movX(R2, R10), alu64K(ALUAdd, R2, -4),
		callH(HelperMapLookupElem), jmpK(JumpEQ, R0, 0, 1), ldx(SizeDW, R0, R0, 12), exit(),
	)
	_, err = run(t, oob, nil, WithMaps(h))
	wantErrAt(t, err, bpf.ErrOutOfBounds, 7)
}

func TestPseudoMapValue(t *testing.T) {
	a := maps.NewArray(16, 2)
	copy(a.Get(0)[8:], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0, 0, 0, 0})
	p := prog(
		ldMapValue(R1, 0, 8),
		ldx(SizeW, R0, R1, 0),
		movK(R2, 1),
		atomicOp(SizeDW, AtomicAdd, R1, R2, 0),
		exit(),
	)
	vm, err := New(p, WithMaps(a))
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		r, err := vm.Run(nil)
		if err != nil || r != 0xddccbbaa+uint64(i) {
			t.Fatalf("run %d = %#x, %v", i, r, err)
		}
	}
	// MapFD handle cannot be dereferenced.
	_, err = run(t, prog(ldMap(R1, 0), ldx(SizeB, R0, R1, 0), exit()), nil, WithMaps(a))
	wantErrAt(t, err, bpf.ErrOutOfBounds, 2)
}

func TestMapUpdateDeleteHelpers(t *testing.T) {
	h := maps.NewHash(4, 4, 2)
	arr := maps.NewArray(4, 2)
	// update(map r6, key=*(fp-4)=k, value=*(fp-8)=7, flags r7); returns r0.
	call := func(helper int32, mapIdx int32, k int32, flags int32) []Instruction {
		return prog(
			st(SizeW, R10, -4, k),
			st(SizeW, R10, -8, 7),
			ldMap(R1, mapIdx),
			movX(R2, R10), alu64K(ALUAdd, R2, -4),
			movX(R3, R10), alu64K(ALUAdd, R3, -8),
			movK(R4, flags),
			callH(helper),
			exit(),
		)
	}
	for _, tc := range []struct {
		name  string
		insns []Instruction
		want  uint64
	}{
		{"create", call(HelperMapUpdateElem, 0, 1, int32(maps.UpdateNoExist)), 0},
		{"noexist", call(HelperMapUpdateElem, 0, 1, int32(maps.UpdateNoExist)), negE(17)},
		{"exist absent", call(HelperMapUpdateElem, 0, 9, int32(maps.UpdateExist)), negE(2)},
		{"any", call(HelperMapUpdateElem, 0, 2, 0), 0},
		{"full", call(HelperMapUpdateElem, 0, 3, 0), negE(7)},
		{"bad flags", call(HelperMapUpdateElem, 0, 1, 9), negE(22)},
		{"delete", call(HelperMapDeleteElem, 0, 1, 0), 0},
		{"delete again", call(HelperMapDeleteElem, 0, 1, 0), negE(2)},
		{"array update", call(HelperMapUpdateElem, 1, 1, 0), 0},
		{"array range", call(HelperMapUpdateElem, 1, 5, 0), negE(7)},
		{"array delete", call(HelperMapDeleteElem, 1, 1, 0), negE(22)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := run(t, tc.insns, nil, WithMaps(h, arr))
			if err != nil || r != tc.want {
				t.Fatalf("r0 = %#x (%v), want %#x", r, err, tc.want)
			}
		})
	}
	if binary.LittleEndian.Uint32(arr.Get(1)) != 7 {
		t.Fatal("array not updated")
	}
	if h.Lookup([]byte{2, 0, 0, 0}) == nil || h.Lookup([]byte{1, 0, 0, 0}) != nil {
		t.Fatal("hash state wrong")
	}
}

func TestLookupMiss(t *testing.T) {
	h := maps.NewHash(4, 4, 2)
	r, err := run(t, prog(
		st(SizeW, R10, -4, 5), ldMap(R1, 0), movX(R2, R10), alu64K(ALUAdd, R2, -4),
		callH(HelperMapLookupElem), exit(),
	), nil, WithMaps(h))
	if err != nil || r != 0 {
		t.Fatalf("r0 = %d, %v", r, err)
	}
}

func TestHelperArgumentErrors(t *testing.T) {
	h := maps.NewHash(4, 4, 2)
	for _, tc := range []struct {
		name  string
		insns []Instruction
		err   error
	}{
		{"null key", prog(ldMap(R1, 0), movK(R2, 0), callH(HelperMapLookupElem), exit()), bpf.ErrOutOfBounds},
		{"key past stack", prog(ldMap(R1, 0), movX(R2, R10), callH(HelperMapLookupElem), exit()), bpf.ErrOutOfBounds},
		{"not a map", prog(movK(R1, 3), movX(R2, R10), alu64K(ALUAdd, R2, -4), callH(HelperMapLookupElem), exit()), bpf.ErrInvalidProgram},
		{"value null", prog(ldMap(R1, 0), movX(R2, R10), alu64K(ALUAdd, R2, -4), movK(R3, 0), callH(HelperMapUpdateElem), exit()), bpf.ErrOutOfBounds},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := run(t, tc.insns, nil, WithMaps(h))
			var ie *bpf.InstructionError
			if !errors.As(err, &ie) || !errors.Is(err, tc.err) {
				t.Fatalf("err = %v, want %v", err, tc.err)
			}
		})
	}
}

func TestSimpleHelpers(t *testing.T) {
	var now uint64 = 1000
	set := DefaultHelpers(
		WithClock(func() uint64 { now += 5; return now }),
		WithRand(func() uint32 { return 0xdeadbeef }),
	)
	for _, tc := range []struct {
		id   int32
		want uint64
	}{
		{HelperKtimeGetNS, 1005},
		{HelperGetPrandomU32, 0xdeadbeef},
		{HelperGetSMPProcessorID, 0},
		{HelperGetCurrentPidTgid, 0},
	} {
		r, err := run(t, prog(callH(tc.id), exit()), nil, WithHelpers(set))
		if err != nil || r != tc.want {
			t.Errorf("helper %d = %#x, %v; want %#x", tc.id, r, err, tc.want)
		}
		now = 1000
	}
	// Default clock is monotonic.
	r1, _ := run(t, prog(callH(HelperKtimeGetNS), exit()), nil)
	r2, _ := run(t, prog(callH(HelperKtimeGetNS), exit()), nil)
	if r2 < r1 {
		t.Fatal("clock went backwards")
	}
	// r1-r5 are clobbered by a call.
	r, err := run(t, prog(movK(R3, 9), callH(HelperGetSMPProcessorID), movX(R0, R3), exit()), nil)
	if err != nil || r != 0 {
		t.Fatalf("r3 after call = %d, %v", r, err)
	}
	// Default random source works.
	if _, err := run(t, prog(callH(HelperGetPrandomU32), exit()), nil); err != nil {
		t.Fatal(err)
	}
}

func TestTracePrintk(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    string
		args [3]int32
		str  string
		want string
	}{
		{"plain", "hello\n", [3]int32{}, "", "hello\n"},
		{"d", "a=%d b=%i", [3]int32{-5, 7}, "", "a=-5 b=7"},
		{"u32 wrap", "%u", [3]int32{-1}, "", "4294967295"},
		{"hex", "%x %X", [3]int32{255, 255}, "", "ff FF"},
		{"long", "%ld %lu %lx", [3]int32{-1, 2, 3}, "", "-1 2 3"},
		{"longlong", "%lld %llu %llx", [3]int32{1, 2, 255}, "", "1 2 ff"},
		{"percent", "100%% sure", [3]int32{}, "", "100% sure"},
		{"width", "[%5d][%-5d][%05d]", [3]int32{42, 42, -42}, "", "[   42][42   ][-0042]"},
		{"ptr", "%p", [3]int32{16}, "", "0x10"},
		{"string", "<%s>", [3]int32{}, "world", "<world>"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			insns := putStr(-64, tc.f)
			insns = append(insns, putStr(-128, tc.str)...)
			insns = append(insns,
				movX(R1, R10), alu64K(ALUAdd, R1, -64),
				movK(R2, int32(len(tc.f)+1)),
				movK(R3, tc.args[0]), movK(R4, tc.args[1]), movK(R5, tc.args[2]),
			)
			if tc.str != "" {
				insns = append(insns, movX(R3, R10), alu64K(ALUAdd, R3, -128))
			}
			insns = append(insns, callH(HelperTracePrintk), exit())
			r, err := run(t, insns, nil, WithHelpers(DefaultHelpers(WithTraceWriter(&buf))))
			if err != nil {
				t.Fatal(err)
			}
			if buf.String() != tc.want || r != uint64(len(tc.want)) {
				t.Fatalf("output %q (ret %d), want %q", buf.String(), r, tc.want)
			}
		})
	}
}

func TestTracePrintkErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    string
		size int32
		want uint64
	}{
		{"unknown verb", "%q", 3, negE(22)},
		{"too many args", "%d%d%d%d", 9, negE(22)},
		{"missing nul", "abc", 3, negE(22)},
		{"zero size", "", 0, negE(22)},
		{"bad s pointer", "%s", 3, negE(14)},
		{"trailing percent", "x%", 3, negE(22)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			insns := putStr(-64, tc.f)
			insns = append(insns,
				movX(R1, R10), alu64K(ALUAdd, R1, -64), movK(R2, tc.size),
				movK(R3, 0), callH(HelperTracePrintk), exit())
			r, err := run(t, insns, nil)
			if err != nil || r != tc.want {
				t.Fatalf("r0 = %#x, %v; want %#x", r, err, tc.want)
			}
		})
	}
	// Unreadable format memory is a program fault.
	_, err := run(t, prog(movK(R1, 0), movK(R2, 4), callH(HelperTracePrintk), exit()), nil)
	wantErrAt(t, err, bpf.ErrOutOfBounds, 2)
}

// tailProg builds a program that bumps counter map 1, then tail calls slot
// idx of prog array map 0 and, if that falls through, returns the helper's
// result.
func tailProg(idx int32) []Instruction {
	return prog(
		movX(R6, R1),
		incr(1),
		movX(R1, R6),
		ldMap(R2, 0),
		movK(R3, idx),
		callH(HelperTailCall),
		exit(), // fell through: r0 is the helper's error
	)
}

func TestTailCallChainAndLimit(t *testing.T) {
	pa := maps.NewProgArray(2)
	cnt := maps.NewArray(8, 1)
	vm, err := New(tailProg(0), WithMaps(pa, cnt))
	if err != nil {
		t.Fatal(err)
	}
	if err := pa.Set(0, vm); err != nil {
		t.Fatal(err)
	}
	r, err := vm.Run(nil)
	if err != nil {
		t.Fatal(err)
	}
	// 1 initial run + 33 tail calls; the 34th attempt falls through.
	if got := u64(cnt.Get(0)); got != 1+MaxTailCalls {
		t.Fatalf("executions = %d, want %d", got, 1+MaxTailCalls)
	}
	if r != negE(7) {
		t.Fatalf("fall through r0 = %#x, want -E2BIG", r)
	}
	// The limit is per run.
	r, _ = vm.Run(nil)
	if got := u64(cnt.Get(0)); got != 2*(1+MaxTailCalls) || r != negE(7) {
		t.Fatalf("second run: executions %d, r0 %#x", got, r)
	}
}

func TestTailCallSemantics(t *testing.T) {
	pa := maps.NewProgArray(4)
	// Target: returns ctx[0] + the byte the caller left on its stack.
	target := prog(ldx(SizeB, R0, R1, 0), ldx(SizeB, R2, R10, -1), alu64X(ALUAdd, R0, R2), exit())
	tvm, err := New(target, WithMaps(pa))
	if err != nil {
		t.Fatal(err)
	}
	if err := pa.Set(1, tvm); err != nil {
		t.Fatal(err)
	}
	if err := pa.Set(2, "not a program"); err != nil {
		t.Fatal(err)
	}
	caller := func(idx int32) []Instruction {
		return prog(
			st(SizeB, R10, -1, 100),
			ldMap(R2, 0), movK(R3, idx),
			callH(HelperTailCall), // r1 is still ctx
			exit(),
		)
	}
	cvm, err := New(caller(1), WithMaps(pa))
	if err != nil {
		t.Fatal(err)
	}
	if r, err := cvm.Run([]byte{5}); err != nil || r != 105 {
		t.Fatalf("tail call = %d, %v; want 105 (ctx and stack kept)", r, err)
	}
	for _, tc := range []struct {
		name string
		idx  int32
		want uint64
	}{
		{"empty slot", 0, negE(2)},
		{"out of range", 9, negE(2)},
		{"not a vm", 2, negE(22)},
	} {
		vm, err := New(caller(tc.idx), WithMaps(pa))
		if err != nil {
			t.Fatal(err)
		}
		if r, err := vm.Run([]byte{5}); err != nil || r != tc.want {
			t.Errorf("%s: r0 = %#x, %v; want %#x", tc.name, r, err, tc.want)
		}
	}
	// A tail call from a bpf-to-bpf callee discards the caller's frames.
	nested := prog(
		call(1), // -> func
		exit(),
		ldMap(R2, 0), movK(R3, 1), callH(HelperTailCall), movK(R0, 5), exit(),
	)
	nvm, err := New(nested, WithMaps(pa))
	if err != nil {
		t.Fatal(err)
	}
	if r, err := nvm.Run([]byte{7}); err != nil || r != 7 {
		t.Fatalf("nested = %d, %v", r, err)
	}
	// Tail call with a map that is not a program array falls through.
	cnt := maps.NewArray(4, 1)
	vm, _ := New(prog(ldMap(R2, 0), movK(R3, 0), callH(HelperTailCall), exit()), WithMaps(cnt))
	if r, err := vm.Run(nil); err != nil || r != negE(22) {
		t.Fatalf("wrong map type: %#x, %v", r, err)
	}
	// A target uses its own maps and helper set.
	other := maps.NewArray(8, 1)
	tv2, _ := New(prog(incr(0), movK(R0, 3), exit()), WithMaps(other))
	if err := pa.Set(3, tv2); err != nil {
		t.Fatal(err)
	}
	vm, _ = New(prog(ldMap(R2, 0), movK(R3, 3), callH(HelperTailCall), exit()), WithMaps(pa))
	if r, err := vm.Run(nil); err != nil || r != 3 || u64(other.Get(0)) != 1 {
		t.Fatalf("own maps: %d, %v, %d", r, err, u64(other.Get(0)))
	}
}

func TestTailCallInstructionBudgetShared(t *testing.T) {
	pa := maps.NewProgArray(1)
	cnt := maps.NewArray(8, 1)
	vm, err := New(tailProg(0), WithMaps(pa, cnt), WithInstructionLimit(100))
	if err != nil {
		t.Fatal(err)
	}
	if err := pa.Set(0, vm); err != nil {
		t.Fatal(err)
	}
	_, err = vm.Run(nil)
	if !errors.Is(err, bpf.ErrInstructionLimit) {
		t.Fatalf("err = %v, want instruction limit", err)
	}
}

func TestHelperExit(t *testing.T) {
	set := NewHelperSet()
	set.Register(42, func(c *Call) (uint64, error) {
		c.Exit(c.R1 + 1)
		return 999, nil
	})
	// Exit works from inside a bpf-to-bpf call too.
	r, err := run(t, prog(movK(R1, 10), call(2), movK(R0, 0), exit(), callH(42), exit()), nil, WithHelpers(set))
	if err != nil || r != 11 {
		t.Fatalf("exit = %d, %v", r, err)
	}
}

func TestHelperErrorAndCustom(t *testing.T) {
	boom := errors.New("boom")
	set := NewHelperSet()
	set.Register(1, func(c *Call) (uint64, error) { return 0, boom })
	set.Register(2, func(c *Call) (uint64, error) {
		b, err := c.Bytes(c.Arg(1), c.Arg(2))
		if err != nil {
			return 0, err
		}
		var sum uint64
		for _, x := range b {
			sum += uint64(x)
		}
		return sum + c.Arg(9), nil
	})
	set.Register(3, func(c *Call) (uint64, error) {
		b, err := c.WritableBytes(c.R1, 2)
		if err != nil {
			return 0, err
		}
		b[0], b[1] = 0xab, 0xcd
		return 0, nil
	})
	_, err := run(t, prog(movK(R0, 0), callH(1), exit()), nil, WithHelpers(set))
	wantErrAt(t, err, boom, 1)
	r, err := run(t, prog(callH(2), exit()), []byte{1, 2, 3}, WithHelpers(set))
	// Run: r1 = &mem, r2 = len.
	if err != nil || r != 6 {
		t.Fatalf("sum = %d, %v", r, err)
	}
	mem := make([]byte, 4)
	if _, err := run(t, prog(callH(3), exit()), mem, WithHelpers(set)); err != nil || mem[0] != 0xab || mem[1] != 0xcd {
		t.Fatalf("WritableBytes: %v %x", err, mem)
	}
	// The packet is read-only.
	vm2, _ := New(prog(ld64(R1, 2<<32), callH(3), exit()), WithHelpers(set))
	if _, err := vm2.RunContext(nil, mem); !errors.Is(err, bpf.ErrOutOfBounds) {
		t.Fatalf("write to packet: %v", err)
	}
	// Register(nil) removes; a removed helper no longer verifies.
	set.Register(1, nil)
	if _, err := New(prog(callH(1), exit()), WithHelpers(set)); !errors.Is(err, bpf.ErrUnknownHelper) {
		t.Fatalf("err = %v", err)
	}
	// An empty HelperSet rejects even the defaults.
	if _, err := New(prog(callH(HelperKtimeGetNS), exit()), WithHelpers(NewHelperSet())); !errors.Is(err, bpf.ErrUnknownHelper) {
		t.Fatalf("err = %v", err)
	}
	// The VM keeps the set it was built with.
	vm3, _ := New(prog(callH(2), exit()), WithHelpers(set))
	set.Register(2, nil)
	if r, err := vm3.Run([]byte{4}); err != nil || r != 4 {
		t.Fatalf("snapshot: %d, %v", r, err)
	}
}

func TestCallX(t *testing.T) {
	r, err := run(t, prog(movK(R2, HelperGetSMPProcessorID), Instruction{Op: OpCall | Opcode(SourceX), Dst: R2}, movK(R0, 4), exit()), nil)
	if err != nil || r != 4 {
		t.Fatalf("callx = %d, %v", r, err)
	}
	_, err = run(t, prog(movK(R2, 12345), Instruction{Op: OpCall | Opcode(SourceX), Dst: R2}, exit()), nil)
	wantErrAt(t, err, bpf.ErrUnknownHelper, 1)
}

func TestCallStringAndArg(t *testing.T) {
	set := NewHelperSet()
	set.Register(1, func(c *Call) (uint64, error) {
		s, err := c.CString(c.R1, 8)
		if err != nil {
			return 0, err
		}
		if c.Arg(0) != 0 || c.Arg(6) != 0 || c.Arg(2) != c.R2 || c.Arg(3) != c.R3 || c.Arg(4) != c.R4 || c.Arg(5) != c.R5 {
			t.Error("Arg")
		}
		return uint64(len(s)), nil
	})
	p := func(s string, extra ...Instruction) []Instruction {
		return prog(putStr(-16, s), movX(R1, R10), alu64K(ALUAdd, R1, -16), callH(1), exit())
	}
	if r, err := run(t, p("abc"), nil, WithHelpers(set)); err != nil || r != 3 {
		t.Fatalf("cstring = %d, %v", r, err)
	}
	if _, err := run(t, p("0123456789"), nil, WithHelpers(set)); !errors.Is(err, bpf.ErrOutOfBounds) {
		t.Fatalf("unterminated: %v", err)
	}
	if _, err := run(t, prog(movK(R1, 0), callH(1), exit()), nil, WithHelpers(set)); !errors.Is(err, bpf.ErrOutOfBounds) {
		t.Fatalf("null: %v", err)
	}
	if _, err := run(t, prog(ld64(R1, 99<<32), callH(1), exit()), nil, WithHelpers(set)); !errors.Is(err, bpf.ErrOutOfBounds) {
		t.Fatalf("bad region: %v", err)
	}
	if _, err := run(t, prog(ld64(R1, 2<<32|50), callH(1), exit()), nil, WithHelpers(set)); !errors.Is(err, bpf.ErrOutOfBounds) {
		t.Fatalf("past region: %v", err)
	}
}

func TestRegionLimit(t *testing.T) {
	h := maps.NewHash(4, 4, 1000)
	for i := range uint32(400) {
		if err := h.Update(binary.LittleEndian.AppendUint32(nil, i), make([]byte, 4), 0); err != nil {
			t.Fatal(err)
		}
	}
	// Look up key r6 for r6 = 0.. until the region budget runs out.
	loop := prog(
		movK(R6, 0),
		stx(SizeW, R10, R6, -4), // pc 1
		ldMap(R1, 0), movX(R2, R10), alu64K(ALUAdd, R2, -4),
		callH(HelperMapLookupElem),
		alu64K(ALUAdd, R6, 1),
		jmpK(JumpLT, R6, 400, -8), // back to pc 1
		movX(R0, R6),
		exit(),
	)
	_, err := run(t, loop, nil, WithMaps(h))
	if !errors.Is(err, ErrRegionLimit) {
		t.Fatalf("err = %v, want ErrRegionLimit", err)
	}
	var ie *bpf.InstructionError
	if !errors.As(err, &ie) {
		t.Fatal("not an InstructionError")
	}
	// Repeated lookups of one key share a region and never hit the limit.
	same := prog(
		movK(R6, 0),
		st(SizeW, R10, -4, 3),
		ldMap(R1, 0), movX(R2, R10), alu64K(ALUAdd, R2, -4),
		callH(HelperMapLookupElem),
		alu64K(ALUAdd, R6, 1),
		jmpK(JumpLT, R6, 1000, -8),
		movX(R0, R6),
		exit(),
	)
	if r, err := run(t, same, nil, WithMaps(h)); err != nil || r != 1000 {
		t.Fatalf("same key: %d, %v", r, err)
	}
	// The budget is per run.
	vm, _ := New(same, WithMaps(h))
	for range 3 {
		if _, err := vm.Run(nil); err != nil {
			t.Fatal(err)
		}
	}
}

func TestMapValueRegionsDoNotLeakAcrossRuns(t *testing.T) {
	a := maps.NewArray(8, 1)
	// Run 1 returns the pointer; use it in run 2 via ctx -> must fault.
	vm, err := New(prog(
		st(SizeW, R10, -4, 0), ldMap(R1, 0), movX(R2, R10), alu64K(ALUAdd, R2, -4),
		callH(HelperMapLookupElem), exit(),
	), WithMaps(a))
	if err != nil {
		t.Fatal(err)
	}
	ptr, err := vm.Run(nil)
	if err != nil || ptr == 0 {
		t.Fatal(err, ptr)
	}
	vm2, _ := New(prog(ldx(SizeDW, R1, R1, 0), ldx(SizeB, R0, R1, 0), exit()), WithMaps(a))
	ctx := binary.LittleEndian.AppendUint64(nil, ptr)
	_, err = vm2.Run(ctx)
	wantErrAt(t, err, bpf.ErrOutOfBounds, 1)
}

func TestMapHelperAllocs(t *testing.T) {
	a := maps.NewArray(8, 1)
	vm, err := New(prog(incr(0), exit()), WithMaps(a))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vm.Run(nil); err != nil {
		t.Fatal(err)
	}
	if n := testing.AllocsPerRun(100, func() {
		if _, err := vm.Run(nil); err != nil {
			t.Fatal(err)
		}
	}); n != 0 {
		t.Fatalf("allocs per lookup run = %v, want 0", n)
	}
}

func TestMapsOptionCopiesList(t *testing.T) {
	a := maps.NewArray(8, 1)
	list := []maps.Map{a}
	vm, err := New(prog(ldMap(R0, 0), exit()), WithMaps(list...))
	if err != nil {
		t.Fatal(err)
	}
	list[0] = nil
	if r, err := vm.Run(nil); err != nil || r != uint64(regionMap)<<32 {
		t.Fatalf("handle = %#x, %v", r, err)
	}
}

func BenchmarkMapCounter(b *testing.B) {
	a := maps.NewArray(8, 1)
	vm, err := New(prog(incr(0), exit()), WithMaps(a))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := vm.Run(nil); err != nil {
			b.Fatal(err)
		}
	}
}

// lookupCounter counts Lookup calls on an array map.
type lookupCounter struct {
	*maps.Array
	n atomic.Int64
}

func (c *lookupCounter) Lookup(key []byte) []byte {
	c.n.Add(1)
	return c.Array.Lookup(key)
}

// TestMapValueResolvedOnce checks that a PseudoMapValue load is resolved by
// New and not on each run, and that runs still see the live map contents.
func TestMapValueResolvedOnce(t *testing.T) {
	arr := &lookupCounter{Array: maps.NewArray(16, 1)}
	vm, err := New(prog(ldMapValue(R1, 0, 8), ldx(SizeDW, R0, R1, 0), exit()), WithMaps(arr))
	if err != nil {
		t.Fatal(err)
	}
	if n := arr.n.Load(); n != 1 {
		t.Fatalf("lookups after New = %d, want 1", n)
	}
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				if _, err := vm.Run(nil); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	v := make([]byte, 16)
	v[8] = 42
	if err := arr.Set(0, v); err != nil {
		t.Fatal(err)
	}
	if got, err := vm.Run(nil); err != nil || got != 42 {
		t.Fatalf("Run = %d, %v; want 42", got, err)
	}
	if n := arr.n.Load(); n != 1 {
		t.Fatalf("lookups after runs = %d, want 1", n)
	}
}

// TestTracePrintkAllocs checks that formatting does not allocate once the
// output buffer pool is warm.
func TestTracePrintkAllocs(t *testing.T) {
	if raceEnabled {
		t.Skip("sync.Pool drops items under the race detector")
	}
	insns := putStr(-64, "a=%d b=%-6u d=%s|")
	insns = append(insns, putStr(-128, "str")...)
	insns = append(insns,
		movX(R1, R10), alu64K(ALUAdd, R1, -64), movK(R2, 18),
		movK(R3, -7), movK(R4, 42), movX(R5, R10), alu64K(ALUAdd, R5, -128),
		callH(HelperTracePrintk), exit())
	vm, err := New(insns, WithHelpers(DefaultHelpers(WithTraceWriter(io.Discard))))
	if err != nil {
		t.Fatal(err)
	}
	if r, err := vm.Run(nil); err != nil || r == 0 || int64(r) < 0 {
		t.Fatalf("Run = %d, %v", int64(r), err)
	}
	if allocs := testing.AllocsPerRun(200, func() {
		if _, err := vm.Run(nil); err != nil {
			t.Fatal(err)
		}
	}); allocs != 0 {
		t.Fatalf("allocs per trace_printk run = %v, want 0", allocs)
	}
}

// TestCallBytesHugeLength: a guest-controlled length near 2^64 must fail with
// ErrOutOfBounds, not wrap around inside the bounds check and panic.
func TestCallBytesHugeLength(t *testing.T) {
	h := NewHelperSet()
	h.Register(100, func(c *Call) (uint64, error) {
		if _, err := c.Bytes(c.R1, c.R2); err != nil {
			return 0, err
		}
		_, err := c.WritableBytes(c.R1, c.R2)
		return 0, err
	})
	for _, n := range []int32{-1, -4, -8, -1 << 31} {
		// r1 = ctx + 4, r2 = n sign-extended to 2^64-|n|.
		_, err := run(t, prog(alu64K(ALUAdd, R1, 4), movK(R2, n), callH(100), exit()), make([]byte, 16), WithHelpers(h))
		if !errors.Is(err, bpf.ErrOutOfBounds) {
			t.Errorf("n=%d: err = %v, want ErrOutOfBounds", n, err)
		}
	}
}
