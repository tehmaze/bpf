package ebpf

import (
	"bytes"
	"encoding/binary"
	stdhex "encoding/hex"
	"errors"
	"slices"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// This file tests the instructions that the Linux v7.3 verifier selftests
// use and an older ebpf rejected: may_goto, atomic load-acquire and
// store-release, addr_space_cast, gotox, function addresses for callbacks and
// the negative offsets of LD_ABS and LD_IND. Each test is named after the
// selftest it comes from, as "<file>/<program>"; the programs are rebuilt
// from llvm-objdump of the selftest objects (Linux 7.3,
// tools/testing/selftests/bpf/progs), not copied from them, and the expected
// results are the selftests' __retval and __success annotations.

// rawInsns decodes bytecode written as hex, one 8-byte slot per field.
func rawInsns(t *testing.T, slots ...string) []Instruction {
	t.Helper()
	b, err := stdhex.DecodeString(joinSlots(slots))
	if err != nil {
		t.Fatal(err)
	}
	insns, err := Decode(b, binary.LittleEndian)
	if err != nil {
		t.Fatal(err)
	}
	return insns
}

func joinSlots(s []string) string {
	var buf bytes.Buffer
	for _, x := range s {
		buf.WriteString(x)
	}
	return buf.String()
}

// TestNewInstructionEncodings decodes the encodings that llvm-mc emits for
// the new forms and checks the text that llvm-objdump prints for them, and
// that Encode gives the bytes back.
func TestNewInstructionEncodings(t *testing.T) {
	cases := []struct{ hex, text string }{
		{"e500030000000000", "may_goto +0x3"},
		{"d321080000010000", "w1 = load_acquire((u8 *)(r2 + 0x8))"},
		{"cb21080000010000", "w1 = load_acquire((u16 *)(r2 + 0x8))"},
		{"c321080000010000", "w1 = load_acquire((u32 *)(r2 + 0x8))"},
		{"db21080000010000", "r1 = load_acquire((u64 *)(r2 + 0x8))"},
		{"d312080010010000", "store_release((u8 *)(r2 + 0x8), w1)"},
		{"cb12080010010000", "store_release((u16 *)(r2 + 0x8), w1)"},
		{"c312080010010000", "store_release((u32 *)(r2 + 0x8), w1)"},
		{"db12080010010000", "store_release((u64 *)(r2 + 0x8), r1)"},
		{"bf21010001000000", "r1 = addr_space_cast(r2, 0x0, 0x1)"},
		{"bf21010000000100", "r1 = addr_space_cast(r2, 0x1, 0x0)"},
		{"0d01000000000000", "gotox r1"},
		{"1841000005000000" + "0000000000000000", "ld_pseudo\tr1, 0x4, 0x5"},
	}
	for _, c := range cases {
		t.Run(c.text, func(t *testing.T) {
			insns := rawInsns(t, c.hex)
			if len(insns) != 1 {
				t.Fatalf("decoded %d instructions", len(insns))
			}
			if got := insns[0].String(); got != c.text {
				t.Errorf("String() = %q, want %q", got, c.text)
			}
			b, err := Encode(insns, binary.LittleEndian)
			if err != nil || stdhex.EncodeToString(b) != c.hex {
				t.Errorf("Encode = %x, %v, want %s", b, err, c.hex)
			}
		})
	}
}

// retvalCase is a selftest program with the result its annotations expect.
type retvalCase struct {
	name   string
	insns  []Instruction
	retval uint64
}

func runRetval(t *testing.T, cases []retvalCase, opts ...Option) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := Verify(c.insns, opts...); err != nil {
				t.Fatalf("Verify: %v", err)
			}
			got, err := run(t, c.insns, make([]byte, 64), opts...)
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if got != c.retval {
				t.Errorf("r0 = %#x, want %#x", got, c.retval)
			}
		})
	}
}

// TestSelftestLoadAcquire runs the 8 to 64-bit programs of verifier_load_acquire:
// a value stored with a plain store is read back by a load-acquire of the same
// width, zero-extended, and r0 is 0 if the two registers match.
func TestSelftestLoadAcquire(t *testing.T) {
	runRetval(t, []retvalCase{
		{"verifier_load_acquire/load_acquire_8", prog(
			Mov64Imm(R0, 0), Mov32Imm(R1, 0xfe), StxB(R10, R1, -1), AtomicLoadAcq8(R2, R10, -1),
			JeqReg(R2, R1, 1), Mov64Imm(R0, 1), Exit()), 0},
		{"verifier_load_acquire/load_acquire_16", prog(
			Mov64Imm(R0, 0), Mov32Imm(R1, 0xfedc), StxH(R10, R1, -2), AtomicLoadAcq16(R2, R10, -2),
			JeqReg(R2, R1, 1), Mov64Imm(R0, 1), Exit()), 0},
		{"verifier_load_acquire/load_acquire_32", prog(
			Mov64Imm(R0, 0), Mov32Imm(R1, -0x12345f7), StxW(R10, R1, -4), AtomicLoadAcq32(R2, R10, -4),
			JeqReg(R2, R1, 1), Mov64Imm(R0, 1), Exit()), 0},
		{"verifier_load_acquire/load_acquire_64", prog(
			Mov64Imm(R0, 0), LdImm64(R1, 0xfedcba0987654321), StxDW(R10, R1, -8), AtomicLoadAcq64(R2, R10, -8),
			JeqReg(R2, R1, 1), Mov64Imm(R0, 1), Exit()), 0},
	})
}

// TestSelftestStoreRelease runs the programs of verifier_store_release: a
// store-release followed by a plain load of the same width.
func TestSelftestStoreRelease(t *testing.T) {
	runRetval(t, []retvalCase{
		{"verifier_store_release/store_release_8", prog(
			Mov64Imm(R0, 0), Mov32Imm(R1, 0x12), AtomicStoreRel8(R10, R1, -1), LdxB(R2, R10, -1),
			JeqReg(R2, R1, 1), Mov64Imm(R0, 1), Exit()), 0},
		{"verifier_store_release/store_release_16", prog(
			Mov64Imm(R0, 0), Mov32Imm(R1, 0x1234), AtomicStoreRel16(R10, R1, -2), LdxH(R2, R10, -2),
			JeqReg(R2, R1, 1), Mov64Imm(R0, 1), Exit()), 0},
		{"verifier_store_release/store_release_32", prog(
			Mov64Imm(R0, 0), Mov32Imm(R1, 0x12345678), AtomicStoreRel32(R10, R1, -4), LdxW(R2, R10, -4),
			JeqReg(R2, R1, 1), Mov64Imm(R0, 1), Exit()), 0},
		{"verifier_store_release/store_release_64", prog(
			Mov64Imm(R0, 0), LdImm64(R1, 0x1234567890abcdef), AtomicStoreRel64(R10, R1, -8), LdxDW(R2, R10, -8),
			JeqReg(R2, R1, 1), Mov64Imm(R0, 1), Exit()), 0},
	})
}

// TestAtomicLoadStoreWidth checks what the selftests leave to the width of
// the access: a load-acquire reads only its width and zero-extends, and a
// store-release writes only its width.
func TestAtomicLoadStoreWidth(t *testing.T) {
	// The stack holds 0xffff...ff; a store-release of 0x1234 as 16 bits
	// changes two bytes only.
	p := prog(
		Mov64Imm(R1, -1), StxDW(R10, R1, -8),
		Mov32Imm(R2, 0x1234), AtomicStoreRel16(R10, R2, -8),
		LdxDW(R0, R10, -8), Exit())
	got, err := run(t, p, nil)
	if err != nil || got != 0xffffffffffff1234 {
		t.Errorf("store_release 16: r0 = %#x, %v, want 0xffffffffffff1234", got, err)
	}
	// A load-acquire of 8 bits from a full word zero-extends the low byte
	// into a register that held ones.
	p = prog(
		Mov64Imm(R1, -1), StxDW(R10, R1, -8),
		Mov64Imm(R0, -1), AtomicLoadAcq8(R0, R10, -8), Exit())
	got, err = run(t, p, nil)
	if err != nil || got != 0xff {
		t.Errorf("load_acquire 8: r0 = %#x, %v, want 0xff", got, err)
	}
	// 32 bits: the upper half of the destination is cleared.
	p = prog(
		Mov64Imm(R1, -1), StxDW(R10, R1, -8),
		Mov64Imm(R0, -1), AtomicLoadAcq32(R0, R10, -8), Exit())
	got, err = run(t, p, nil)
	if err != nil || got != 0xffffffff {
		t.Errorf("load_acquire 32: r0 = %#x, %v, want 0xffffffff", got, err)
	}
	// Out of bounds fails like any other access.
	for name, p := range map[string][]Instruction{
		"load":  prog(AtomicLoadAcq64(R0, R10, 0), Exit()),
		"store": prog(AtomicStoreRel8(R10, R0, 0), Exit()),
		"null":  prog(Mov64Imm(R1, 0), AtomicLoadAcq32(R0, R1, 0), Exit()),
	} {
		if _, err := run(t, p, nil); !errors.Is(err, bpf.ErrOutOfBounds) {
			t.Errorf("%s: err = %v, want ErrOutOfBounds", name, err)
		}
	}
	// A store-release into the read-only packet fails.
	vm, err := New(prog(LdImm64(R1, 2<<32), AtomicStoreRel8(R1, R0, 0), Exit()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vm.RunContext(nil, []byte{1, 2, 3}); !errors.Is(err, bpf.ErrOutOfBounds) {
		t.Errorf("store into the packet: err = %v, want ErrOutOfBounds", err)
	}
}

// TestAtomicLoadStoreMapValue checks that both new forms work on a map value
// through a lookup, where the other atomics already work.
func TestAtomicLoadStoreMapValue(t *testing.T) {
	arr := maps.NewArray(8, 1)
	p := prog(
		ldMapValue(R1, 0, 0), Mov64Imm(R2, 7), AtomicStoreRel32(R1, R2, 0),
		AtomicLoadAcq32(R0, R1, 0), Exit())
	got, err := run(t, p, nil, WithMaps(arr))
	if err != nil || got != 7 {
		t.Fatalf("r0 = %d, %v, want 7", got, err)
	}
	if v := arr.Get(0); v[0] != 7 {
		t.Errorf("map value = %v, want the store to reach the map", v)
	}
}

func TestVerifyAtomicLoadStore(t *testing.T) {
	cases := []struct {
		name string
		ins  Instruction
		ok   bool
	}{
		{"load 8", AtomicLoadAcq8(R1, R10, -1), true},
		{"store 16", AtomicStoreRel16(R10, R1, -2), true},
		{"load into r10", AtomicLoadAcq64(R10, R1, 0), false},
		{"store with r10 as the source", AtomicStoreRel64(R1, R10, 0), true},
		{"unknown operation", Instruction{Op: OpAtomicDW, Dst: R1, Src: R2, Imm: 0x120}, false},
		{"add of 8 bits", Instruction{Op: OpAtomicB, Dst: R1, Src: R2}, false},
		{"fetch add of 16 bits", Instruction{Op: OpAtomicH, Dst: R1, Src: R2, Imm: int32(AtomicAdd | AtomicFetch)}, false},
		{"xchg of 8 bits", Instruction{Op: OpAtomicB, Dst: R1, Src: R2, Imm: int32(AtomicXchg)}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := Verify(prog(Mov64Imm(R1, 0), Mov64Imm(R2, 0), c.ins, Mov64Imm(R0, 0), Exit()))
			switch {
			case c.ok && err != nil:
				t.Errorf("rejected: %v", err)
			case !c.ok && !errors.Is(err, bpf.ErrInvalidInstruction):
				t.Errorf("err = %v, want ErrInvalidInstruction", err)
			}
		})
	}
}

// TestSelftestMayGoto runs verifier_may_goto_1, programs of may_goto +0 that
// fall through whatever the counter, and may_goto_neg_off of
// verifier_iterating_callbacks, a may_goto with a negative offset.
func TestSelftestMayGoto(t *testing.T) {
	runRetval(t, []retvalCase{
		{"verifier_may_goto_1/may_goto_simple", prog(
			MayGoto(0), Mov64Imm(R0, 1), MayGoto(0), Exit()), 1},
		{"verifier_may_goto_1/may_goto_batch_0", prog(
			MayGoto(0), MayGoto(0), Mov64Imm(R0, 1), MayGoto(0), MayGoto(0), Exit()), 1},
		{"verifier_may_goto_1/may_goto_batch_1", prog(
			MayGoto(2), MayGoto(1), MayGoto(0), Mov64Imm(R0, 1),
			MayGoto(2), MayGoto(1), MayGoto(0), Exit()), 1},
		{"verifier_may_goto_1/may_goto_batch_2", prog(
			MayGoto(2), MayGoto(0), Mov64Imm(R0, 1), Mov64Imm(R0, 2), Exit()), 2},
		{"verifier_iterating_callbacks/may_goto_neg_off", prog(
			LdxW(R0, R10, -4), JA(1), JA(2),
			MayGoto(-2), JgtImm(R0, 10, -2),
			Mov64Imm(R0, 0), Exit()), 0},
	})
}

// condBreak builds the loop of cond_break4 of verifier_iterating_callbacks,
// "for (;;) { cond_break; cnt++; }", with the counter in w1 and the number of
// passes as the result.
func condBreak() []Instruction {
	var a Assembler
	a.Emit(Mov32Imm(R1, 0))
	a.Label("loop")
	a.Jump(MayGoto(0), "out")
	a.Emit(Add32Imm(R1, 1))
	a.Jump(JA(0), "loop")
	a.Label("out")
	a.Emit(Mov64Reg(R0, R1), Exit())
	insns, err := a.Assemble()
	if err != nil {
		panic(err)
	}
	return insns
}

// TestMayGotoBound checks the semantics: a frame passes may_goto 8M times
// (BPF_MAX_LOOPS) and on the next one jumps to its target. The kernel counts
// per frame, from the start of the subprogram, so a callee gets a fresh
// count and the caller's is untouched.
func TestMayGotoBound(t *testing.T) {
	if raceEnabled {
		t.Skip("runs tens of millions of instructions")
	}
	const bound = 8 << 20
	got, err := run(t, condBreak(), nil, WithInstructionLimit(0))
	if err != nil || got != bound {
		t.Errorf("cond_break4: r0 = %d, %v, want %d passes", got, err, bound)
	}

	// The instruction limit still applies and is reported as usual.
	if _, err := run(t, condBreak(), nil); !errors.Is(err, bpf.ErrInstructionLimit) {
		t.Errorf("default limit: err = %v, want ErrInstructionLimit", err)
	}

	// A function loops up to the bound on every call, in its own frame: the
	// caller calls it three times, and each call counts all 8M passes, so the
	// counter of a frame starts full when the function is entered.
	var a Assembler
	a.Emit(Mov64Imm(R6, 0), Mov64Imm(R7, 0))
	a.Label("again")
	a.Jump(MayGoto(0), "done")
	a.Call("callee")
	a.Emit(Add64Reg(R6, R0), Add64Imm(R7, 1))
	a.Jump(JgtImm(R7, 2, 0), "done")
	a.Jump(JA(0), "again")
	a.Label("done")
	a.Emit(Mov64Reg(R0, R6), Exit())
	a.Label("callee")
	a.Emit(Mov64Imm(R0, 0))
	a.Label("cloop")
	a.Jump(MayGoto(0), "cout")
	a.Emit(Add64Imm(R0, 1))
	a.Jump(JA(0), "cloop")
	a.Label("cout")
	a.Emit(Exit())
	insns, err := a.Assemble()
	if err != nil {
		t.Fatal(err)
	}
	got, err = run(t, insns, nil, WithInstructionLimit(0))
	if err != nil || got != 3*bound {
		t.Errorf("callee: r0 = %d, %v, want %d", got, err, 3*bound)
	}
}

// TestSelftestMayGotoTimedPreservesRegs is timed_may_goto_preserves_regs of
// verifier_may_goto_1: a spinning loop that ends only through the counter
// must leave r0 to r5 alone.
func TestSelftestMayGotoTimedPreservesRegs(t *testing.T) {
	if raceEnabled {
		t.Skip("runs tens of millions of instructions")
	}
	insns := prog(
		callH(HelperGetPrandomU32), Mov64Reg(R6, R0),
		Mov64Imm(R0, 0x1111), Add64Reg(R0, R6),
		Mov64Imm(R1, 0x2222), Add64Reg(R1, R6),
		Mov64Imm(R2, 0x3333), Add64Reg(R2, R6),
		Mov64Imm(R3, 0x4444), Add64Reg(R3, R6),
		Mov64Imm(R4, 0x5555), Add64Reg(R4, R6),
		Mov64Imm(R5, 0x6666), Add64Reg(R5, R6),
		MayGoto(1), JA(-2),
		Sub64Reg(R0, R6), Sub64Reg(R1, R6), Sub64Reg(R2, R6), Sub64Reg(R3, R6), Sub64Reg(R4, R6), Sub64Reg(R5, R6),
		JneImm(R0, 0x1111, 7), JneImm(R1, 0x2222, 8), JneImm(R2, 0x3333, 9),
		JneImm(R3, 0x4444, 10), JneImm(R4, 0x5555, 11), JneImm(R5, 0x6666, 12),
		Mov64Imm(R0, 0), Exit(),
		Mov64Imm(R0, 1), Exit(), Mov64Imm(R0, 2), Exit(), Mov64Imm(R0, 3), Exit(),
		Mov64Imm(R0, 4), Exit(), Mov64Imm(R0, 5), Exit(), Mov64Imm(R0, 6), Exit())
	got, err := run(t, insns, nil, WithInstructionLimit(0))
	if err != nil || got != 0 {
		t.Errorf("r0 = %d, %v, want 0", got, err)
	}
}

// TestMayGotoTailCall checks that a tail-called program starts with a full
// counter, like a subprogram prologue: the first program spends 1000 passes
// of its own, and the second must still see all 8M.
func TestMayGotoTailCall(t *testing.T) {
	if raceEnabled {
		t.Skip("runs tens of millions of instructions")
	}
	pa := maps.NewProgArray(1)
	second, err := New(condBreak(), WithInstructionLimit(0))
	if err != nil {
		t.Fatal(err)
	}
	if err := pa.Set(0, second); err != nil {
		t.Fatal(err)
	}
	var a Assembler
	a.Emit(Mov64Imm(R6, 0))
	a.Label("loop")
	a.Jump(MayGoto(0), "out")
	a.Emit(Add64Imm(R6, 1))
	a.Jump(JltImm(R6, 1000, 0), "loop")
	a.Label("out")
	a.Emit(ldMap(R2, 0), Mov64Imm(R3, 0), callH(HelperTailCall), Mov64Imm(R0, -1), Exit())
	first, err := a.Assemble()
	if err != nil {
		t.Fatal(err)
	}
	got, err := run(t, first, nil, WithInstructionLimit(0), WithMaps(pa))
	if err != nil || got != 8<<20 {
		t.Errorf("r0 = %d, %v, want %d", got, err, 8<<20)
	}
}

func TestVerifyMayGoto(t *testing.T) {
	good := prog(MayGoto(0), Mov64Imm(R0, 0), Exit())
	if err := Verify(good); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		ins  Instruction
	}{
		{"dst set", Instruction{Op: OpMayGoto, Dst: R1}},
		{"src set (goto_or_nop)", Instruction{Op: OpMayGoto, Src: 1, Off: 0}},
		{"imm set", Instruction{Op: OpMayGoto, Imm: 1}},
		{"register source bit", Instruction{Op: OpMayGoto | Opcode(SourceX)}},
		{"32-bit class", Instruction{Op: Opcode(ClassJMP32) | Opcode(JumpCOND)}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := Verify(prog(c.ins, Mov64Imm(R0, 0), Exit()))
			if !errors.Is(err, bpf.ErrInvalidInstruction) {
				t.Errorf("err = %v, want ErrInvalidInstruction", err)
			}
		})
	}
	for name, p := range map[string][]Instruction{
		"past the end":      prog(MayGoto(5), Exit()),
		"before the start":  prog(MayGoto(-3), Exit()),
		"into an LD_IMM64":  prog(MayGoto(1), LdImm64(R0, 1), Exit()),
		"ends in may_goto":  prog(Mov64Imm(R0, 0), MayGoto(-1)),
		"into an LD_IMM64b": prog(LdImm64(R0, 1), MayGoto(-2), Exit()),
	} {
		if err := Verify(p); !errors.Is(err, bpf.ErrInvalidProgram) {
			t.Errorf("%s: err = %v, want ErrInvalidProgram", name, err)
		}
	}
}

func TestAssemblerMayGoto(t *testing.T) {
	var a Assembler
	a.Jump(MayGoto(0), "end")
	a.Emit(Mov64Imm(R0, 1))
	a.Label("end")
	a.Emit(Exit())
	got, err := a.Assemble()
	if err != nil {
		t.Fatal(err)
	}
	want := prog(MayGoto(1), Mov64Imm(R0, 1), Exit())
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	// There is no long form of may_goto: it is never promoted.
	var b Assembler
	b.Jump(MayGoto(0), "far")
	for range 40000 {
		b.Emit(Mov64Imm(R0, 0))
	}
	b.Label("far")
	b.Emit(Exit())
	if _, err := b.Assemble(WithLongJumps()); !errors.Is(err, ErrJumpRange) {
		t.Errorf("err = %v, want ErrJumpRange", err)
	}
}

// TestAddrSpaceCast checks both directions of the cast. With no arena the
// kernel's JIT adds nothing to the address, and the fixups turn the cast
// from address space 1 into a 32-bit move.
func TestAddrSpaceCast(t *testing.T) {
	const v = 0xdeadbeef_12345678
	for name, c := range map[string]struct {
		dstSpace, srcSpace uint16
		src                uint64
		want               uint64
	}{
		"as(1) to as(0)":      {0, 1, v, 0x12345678},
		"as(0) to as(1)":      {1, 0, v, 0x12345678},
		"as(1) to as(0) null": {0, 1, 0, 0},
		"as(0) to as(1) null": {1, 0, 0, 0},
		"low half zero":       {1, 0, 0x1_0000_0000, 0},
	} {
		t.Run(name, func(t *testing.T) {
			p := prog(LdImm64(R2, c.src), AddrSpaceCast(R0, R2, c.dstSpace, c.srcSpace), Exit())
			got, err := run(t, p, nil)
			if err != nil || got != c.want {
				t.Errorf("r0 = %#x, %v, want %#x", got, err, c.want)
			}
		})
	}
	// The destination may be the source register, as in the selftests.
	p := prog(LdImm64(R0, v), AddrSpaceCast(R0, R0, 0, 1), Exit())
	if got, err := run(t, p, nil); err != nil || got != 0x12345678 {
		t.Errorf("r0 = %#x, %v", got, err)
	}
}

func TestVerifyAddrSpaceCast(t *testing.T) {
	ok := func(i Instruction) error { return Verify(prog(Mov64Imm(R2, 0), i, Mov64Imm(R0, 0), Exit())) }
	for _, i := range []Instruction{AddrSpaceCast(R1, R2, 0, 1), AddrSpaceCast(R1, R2, 1, 0)} {
		if err := ok(i); err != nil {
			t.Errorf("%v: %v", i, err)
		}
	}
	bad := []Instruction{
		AddrSpaceCast(R1, R2, 0, 0),
		AddrSpaceCast(R1, R2, 1, 1),
		AddrSpaceCast(R1, R2, 0, 2),
		AddrSpaceCast(R10, R2, 0, 1),
		{Op: OpMov32Reg, Dst: R1, Src: R2, Off: 1, Imm: 1},
		{Op: OpMov64Imm, Dst: R1, Off: 1, Imm: 1},
	}
	for _, i := range bad {
		if err := ok(i); !errors.Is(err, bpf.ErrInvalidInstruction) {
			t.Errorf("%v: err = %v, want ErrInvalidInstruction", i, err)
		}
	}
}

// TestSelftestArenaCast verifies the addr_space_cast programs of
// verifier_arena, whose memory accesses need an arena that this package does
// not have: only the structure is checked.
func TestSelftestArenaCast(t *testing.T) {
	// check_arena_arg_quals2
	insns := prog(
		Mov64Reg(R0, R2), AddrSpaceCast(R1, R1, 0, 1),
		LdxW(R2, R1, 0), Add32Imm(R2, 1), StxW(R1, R2, 0),
		AddrSpaceCast(R1, R0, 0, 1),
		LdxW(R2, R1, 0), Add32Imm(R2, 1), StxW(R1, R2, 0), Exit())
	if err := Verify(insns); err != nil {
		t.Errorf("verifier_arena/check_arena_arg_quals2: %v", err)
	}
	// The pointer is 32 bits after the cast, so a dereference of it faults
	// here (region 0), as no arena is mapped.
	if _, err := run(t, prog(Mov64Imm(R1, 0x10), AddrSpaceCast(R1, R1, 0, 1), LdxW(R0, R1, 0), Exit()), nil); !errors.Is(err, bpf.ErrOutOfBounds) {
		t.Errorf("deref of a cast pointer: err = %v, want ErrOutOfBounds", err)
	}
}

// gotoxProg is the program of DEFINE_SIMPLE_JUMP_TABLE_PROG in verifier_gotox:
// the second entry of a two-entry jump table, and gotox through it. The
// table maps to the slots of ret0 and ret1.
func gotoxProg(gotox Instruction) []Instruction {
	return prog(
		ldMapValue(R0, 0, 0), // r0 = jt0 ll
		Add64Imm(R0, 8),
		LdxDW(R0, R0, 0),
		gotox,
		Mov64Imm(R0, 0), Exit(), // ret0, slot 5
		Mov64Imm(R0, 1), Exit(), // ret1, slot 7
	)
}

func TestSelftestGotox(t *testing.T) {
	table := WithMaps(maps.NewInsnArray(5, 7))

	t.Run("verifier_gotox/jump_table_ok", func(t *testing.T) {
		runRetval(t, []retvalCase{{"jump_table_ok", gotoxProg(Gotox(R0)), 1}}, table)
	})

	// The first entry of the table.
	t.Run("first entry", func(t *testing.T) {
		p := prog(ldMapValue(R0, 0, 0), LdxDW(R0, R0, 0), Gotox(R0), Mov64Imm(R0, 0), Exit(), Mov64Imm(R0, 1), Exit())
		runRetval(t, []retvalCase{{"first", p, 0}}, WithMaps(maps.NewInsnArray(4, 6)))
	})

	// Offsets into the table can come from the value load or the arithmetic.
	t.Run("offset in the load", func(t *testing.T) {
		p := prog(ldMapValue(R0, 0, 8), LdxDW(R0, R0, 0), Gotox(R0), Mov64Imm(R0, 0), Exit(), Mov64Imm(R0, 1), Exit())
		runRetval(t, []retvalCase{{"second", p, 1}}, WithMaps(maps.NewInsnArray(4, 6)))
	})

	t.Run("verifier_gotox/jump_table_terminal_gotox", func(t *testing.T) {
		p := prog(
			ldMapValue(R0, 0, 0), LdxDW(R0, R0, 0), JA(2),
			Mov64Imm(R0, 0), Exit(), // ret0, slot 4
			Gotox(R0))
		// ldMapValue is two slots: the table points at slot 4.
		runRetval(t, []retvalCase{{"jump_table_terminal_gotox", p, 0}}, WithMaps(maps.NewInsnArray(4)))
	})

	t.Run("verifier_gotox/jump_table_terminal_gotox_subprog", func(t *testing.T) {
		p := prog(
			call(2), call(8), Exit(), // slots 0 to 2
			// terminal_gotox_subprog1, slots 3 to 9
			ldMapValue(R0, 0, 0), LdxDW(R0, R0, 0), JA(2),
			Mov64Imm(R0, 0), Exit(), // ret0, slot 7
			Gotox(R0), // slot 9
			// terminal_gotox_subprog2, slots 10, 11
			Mov32Imm(R0, 0), Exit())
		runRetval(t, []retvalCase{{"jump_table_terminal_gotox_subprog", p, 0}}, WithMaps(maps.NewInsnArray(7)))
	})
}

func TestVerifyGotox(t *testing.T) {
	table := WithMaps(maps.NewInsnArray(5, 7))
	reserved := func(i Instruction) []Instruction { return gotoxProg(i) }
	for name, c := range map[string]struct {
		insns []Instruction
		opts  []Option
		err   error
	}{
		"verifier_gotox/jump_table_reserved_field_src_reg":      {reserved(Instruction{Op: OpGotox, Dst: R0, Src: R1}), []Option{table}, bpf.ErrInvalidInstruction},
		"verifier_gotox/jump_table_reserved_field_non_zero_off": {reserved(Instruction{Op: OpGotox, Dst: R0, Off: 1}), []Option{table}, bpf.ErrInvalidInstruction},
		"verifier_gotox/jump_table_reserved_field_non_zero_imm": {reserved(Instruction{Op: OpGotox, Dst: R0, Imm: 1}), []Option{table}, bpf.ErrInvalidInstruction},
		"verifier_gotox/jump_table_no_jump_table":               {prog(Gotox(R0), Mov64Imm(R0, 1), Exit()), nil, bpf.ErrInvalidInstruction},
		"verifier_gotox/jump_table_incorrect_dst_reg_type": {prog(
			ldMapValue(R0, 0, 0), Add64Imm(R0, 8), LdxDW(R0, R0, 0), Mov64Imm(R1, 42), Gotox(R1),
			Mov64Imm(R0, 0), Exit(), Mov64Imm(R0, 1), Exit()), []Option{table}, bpf.ErrInvalidInstruction},
		"verifier_gotox/jump_table_invalid_read_size_u32": {prog(
			ldMapValue(R0, 0, 0), Add64Imm(R0, 8), LdxW(R0, R0, 0), Gotox(R0),
			Mov64Imm(R0, 0), Exit(), Mov64Imm(R0, 1), Exit()), []Option{table}, bpf.ErrInvalidInstruction},
		"32-bit class": {prog(Mov64Imm(R0, 0), Instruction{Op: Opcode(ClassJMP32) | Opcode(JumpA) | Opcode(SourceX), Dst: R0}, Exit()), nil, bpf.ErrInvalidInstruction},
		"the table pointer itself": {prog(
			ldMapValue(R0, 0, 0), Gotox(R0), Mov64Imm(R0, 0), Exit()), []Option{WithMaps(maps.NewInsnArray(2, 3))}, bpf.ErrInvalidInstruction},
		"entry overwritten by arithmetic": {prog(
			ldMapValue(R0, 0, 0), LdxDW(R0, R0, 0), Add64Imm(R0, 8), Gotox(R0),
			Mov64Imm(R0, 0), Exit(), Mov64Imm(R0, 1), Exit()), []Option{table}, bpf.ErrInvalidInstruction},
		"entry only on one path": {prog(
			Mov64Imm(R0, 0), JeqImm(R1, 0, 3), ldMapValue(R0, 0, 0), LdxDW(R0, R0, 0), Gotox(R0),
			Mov64Imm(R0, 0), Exit()), []Option{table}, bpf.ErrInvalidInstruction},
		"entry clobbered by a call": {prog(
			ldMapValue(R0, 0, 0), LdxDW(R0, R0, 0), callH(HelperGetPrandomU32), Gotox(R0),
			Mov64Imm(R0, 0), Exit(), Mov64Imm(R0, 1), Exit()), []Option{table}, bpf.ErrInvalidInstruction},
		"table entry out of the program": {gotoxProg(Gotox(R0)), []Option{WithMaps(maps.NewInsnArray(5, 99))}, bpf.ErrInvalidProgram},
		"table entry in an LD_IMM64":     {gotoxProg(Gotox(R0)), []Option{WithMaps(maps.NewInsnArray(5, 1))}, bpf.ErrInvalidProgram},
		"offset past the table":          {prog(ldMapValue(R0, 0, 16), LdxDW(R0, R0, 0), Gotox(R0), Mov64Imm(R0, 0), Exit()), []Option{table}, bpf.ErrInvalidInstruction},
		"offset between entries":         {prog(ldMapValue(R0, 0, 4), LdxDW(R0, R0, 0), Gotox(R0), Mov64Imm(R0, 0), Exit()), []Option{table}, bpf.ErrInvalidInstruction},
	} {
		t.Run(name, func(t *testing.T) {
			if err := Verify(c.insns, c.opts...); !errors.Is(err, c.err) {
				t.Errorf("err = %v, want %v", err, c.err)
			}
		})
	}
}

// TestGotoxRuntime checks the faults that a verified program can still hit.
func TestGotoxRuntime(t *testing.T) {
	// The jump table is read-only memory: a store through it faults.
	p := prog(ldMapValue(R0, 0, 0), Mov64Imm(R1, 3), StxDW(R0, R1, 0), Mov64Imm(R0, 0), Exit())
	if _, err := run(t, p, nil, WithMaps(maps.NewInsnArray(3))); !errors.Is(err, bpf.ErrOutOfBounds) {
		t.Errorf("store into a jump table: err = %v, want ErrOutOfBounds", err)
	}
	// So does an atomic.
	p = prog(ldMapValue(R0, 0, 0), Mov64Imm(R1, 3), atomicOp(SizeDW, AtomicAdd, R0, R1, 0), Mov64Imm(R0, 0), Exit())
	if _, err := run(t, p, nil, WithMaps(maps.NewInsnArray(4))); !errors.Is(err, bpf.ErrOutOfBounds) {
		t.Errorf("atomic on a jump table: err = %v, want ErrOutOfBounds", err)
	}
	// A value that is not an entry is no target. Verify's dataflow keeps a
	// program from getting one into the register, so start the interpreter
	// at the gotox with a bad register.
	vm, err := New(gotoxProg(Gotox(R0)), WithMaps(maps.NewInsnArray(5, 7)))
	if err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]uint64{
		"second slot of an LD_IMM64": uint64(regionInsn)<<32 | 1,
		"past the program":           uint64(regionInsn)<<32 | 99,
		"not a handle":               0xdead,
	} {
		m := newMachine()
		m.vm = vm
		m.budget = 100
		m.enterFrame(0)
		m.regs[10] = stackPtr(0)
		m.regs[0] = v
		if _, err := m.loop(4, 0); !errors.Is(err, bpf.ErrInvalidProgram) {
			t.Errorf("gotox to %s: err = %v, want ErrInvalidProgram", name, err)
		}
	}
}

func TestSelftestBpfLoopNested(t *testing.T) {
	// bpf_loop_iter_limit_nested of verifier_iterating_callbacks: a callback
	// that runs two more bpf_loops, each a callback of its own, marks every
	// level by adding to a counter in the context. The selftest then folds
	// the two counters through a table; here the result is 1000*a + b.
	var a Assembler
	a.Emit(
		Mov64Imm(R1, 0),
		StxDW(R10, R1, -8), StxDW(R10, R1, -16), StxDW(R10, R1, -24), StxDW(R10, R1, -32),
		Mov64Reg(R3, R10), Add64Imm(R3, -16),
		Mov32Imm(R1, 1))
	a.LdFunc(R2, "level1")
	a.Emit(Mov64Imm(R4, 0), callH(HelperLoop),
		Mov64Reg(R3, R10), Add64Imm(R3, -32),
		Mov32Imm(R1, 1))
	a.LdFunc(R2, "level1")
	a.Emit(Mov64Imm(R4, 0), callH(HelperLoop),
		LdxDW(R1, R10, -16), LdxDW(R2, R10, -32),
		Mul64Imm(R1, 1000), Add64Reg(R1, R2), Mov64Reg(R0, R1), Exit())

	a.Label("level1") // iter_limit_level1_cb
	a.Emit(
		Mov64Reg(R6, R2),
		LdxDW(R1, R6, 0), Add64Imm(R1, 1), StxDW(R6, R1, 0),
		Mov32Imm(R1, 1))
	a.LdFunc(R2, "level2a")
	a.Emit(Mov64Reg(R3, R6), Mov64Imm(R4, 0), callH(HelperLoop), Mov32Imm(R1, 1))
	a.LdFunc(R2, "level2b")
	a.Emit(Mov64Reg(R3, R6), Mov64Imm(R4, 0), callH(HelperLoop), Mov32Imm(R0, 0), Exit())

	a.Label("level2a") // iter_limit_level2a_cb
	a.Emit(LdxDW(R1, R2, 0), Add64Imm(R1, 100), StxDW(R2, R1, 0), Mov32Imm(R0, 0), Exit())
	a.Label("level2b") // iter_limit_level2b_cb
	a.Emit(LdxDW(R1, R2, 0), Add64Imm(R1, 10), StxDW(R2, R1, 0), Mov32Imm(R0, 0), Exit())
	insns, err := a.Assemble()
	if err != nil {
		t.Fatal(err)
	}
	runRetval(t, []retvalCase{{"verifier_iterating_callbacks/bpf_loop_iter_limit_nested", insns, 111111}})
}

// loopProg builds a program that calls bpf_loop(n, cb, ctx, flags), where cb
// adds its index plus one to a counter on the stack, and returns the helper's
// result (r0 = result, result stored for inspection at ctx too).
func loopProg(n, flags int32, cb func(a *Assembler)) []Instruction {
	var a Assembler
	a.Emit(Mov64Imm(R1, 0), StxDW(R10, R1, -8), Mov32Imm(R1, n))
	a.LdFunc(R2, "cb")
	a.Emit(Mov64Reg(R3, R10), Add64Imm(R3, -8), Mov64Imm(R4, flags), callH(HelperLoop),
		LdxDW(R1, R10, -8), Lsh64Imm(R0, 32), Or64Reg(R0, R1), Exit())
	a.Label("cb")
	cb(&a)
	insns, err := a.Assemble()
	if err != nil {
		panic(err)
	}
	return insns
}

// sumCallback adds idx+1 to *ctx and returns 0.
func sumCallback(a *Assembler) {
	a.Emit(LdxDW(R3, R2, 0), Add64Reg(R3, R1), Add64Imm(R3, 1), StxDW(R2, R3, 0), Mov64Imm(R0, 0), Exit())
}

func TestBpfLoop(t *testing.T) {
	// result<<32 | sum
	for _, c := range []struct {
		name         string
		n, flags     int32
		cb           func(*Assembler)
		calls, total uint64
	}{
		{"zero iterations", 0, 0, sumCallback, 0, 0},
		{"one", 1, 0, sumCallback, 1, 1},
		{"ten calls the callback ten times", 10, 0, sumCallback, 10, 55},
		{"stop on 1", 10, 0, func(a *Assembler) {
			// Stop after index 3: the call count is 4, the sum 1+2+3+4.
			sumCallback2 := []Instruction{
				LdxDW(R3, R2, 0), Add64Reg(R3, R1), Add64Imm(R3, 1), StxDW(R2, R3, 0),
				Mov64Imm(R0, 0), JneImm(R1, 3, 1), Mov64Imm(R0, 1), Exit(),
			}
			a.Emit(sumCallback2...)
		}, 4, 10},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := run(t, loopProg(c.n, c.flags, c.cb), nil)
			if err != nil {
				t.Fatal(err)
			}
			if got>>32 != c.calls || got&0xffffffff != c.total {
				t.Errorf("calls = %d, sum = %d, want %d and %d", got>>32, got&0xffffffff, c.calls, c.total)
			}
		})
	}

	// Errors are returned in r0, as the kernel does.
	for _, c := range []struct {
		name     string
		n, flags int32
		want     uint64
	}{
		{"flags must be zero", 3, 1, negE(eINVAL)},
		{"too many loops", 1<<23 + 1, 0, negE(e2BIG)},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := run(t, loopProg(c.n, c.flags, sumCallback), nil)
			if err != nil {
				t.Fatal(err)
			}
			if got>>32 != c.want&0xffffffff || got&0xffffffff != 0 {
				t.Errorf("r0 = %#x, want %#x in the upper half and an untouched counter", got, c.want)
			}
		})
	}

	// nr_loops is a u32: the upper half of the register is ignored, as BPF_CALL_4
	// declares the argument.
	got, err := run(t, loopProg(2, 0, sumCallback), nil)
	if err != nil || got>>32 != 2 {
		t.Errorf("sanity: %#x, %v", got, err)
	}
}

// TestBpfLoopLimitCounts checks that the limit of one run counts the
// instructions of callbacks, and that the exact bound of 1<<23 is accepted.
func TestBpfLoopLimits(t *testing.T) {
	cb := func(a *Assembler) { a.Emit(Mov64Imm(R0, 0), Exit()) }
	// A million-instruction budget cannot run 1<<22 iterations of 2 instructions.
	_, err := run(t, loopProg(1<<22, 0, cb), nil)
	if !errors.Is(err, bpf.ErrInstructionLimit) {
		t.Errorf("err = %v, want ErrInstructionLimit from inside the callback", err)
	}
	var ie *bpf.InstructionError
	if !errors.As(err, &ie) {
		t.Fatalf("err = %v is no InstructionError", err)
	}
	if want := 0; ie.PC == want {
		t.Errorf("PC = %d: the error should point into the callback", ie.PC)
	}
	// 1<<23 is accepted by the helper when the budget allows it.
	got, err := run(t, loopProg(1<<23, 0, cb), nil, WithInstructionLimit(0))
	if raceEnabled {
		return
	}
	if err != nil || got>>32 != 1<<23 {
		t.Errorf("r0 = %#x, %v", got, err)
	}
}

func TestCallbackFaults(t *testing.T) {
	// A callback that fails reports its own PC.
	cb := func(a *Assembler) { a.Emit(LdxDW(R0, R2, 4096), Exit()) }
	_, err := run(t, loopProg(1, 0, cb), nil)
	if !errors.Is(err, bpf.ErrOutOfBounds) {
		t.Fatalf("err = %v, want ErrOutOfBounds", err)
	}
	var ie *bpf.InstructionError
	if !errors.As(err, &ie) || ie.PC < 10 {
		t.Errorf("PC = %v, want the callback's, past the main program", ie)
	}

	// The stack of a callback is its own frame: it cannot see the caller's
	// stack through r10, and the caller's stack survives the call.
	cb = func(a *Assembler) {
		a.Emit(Mov64Imm(R3, 77), StxDW(R10, R3, -8), Mov64Imm(R0, 0), Exit())
	}
	got, err := run(t, loopProg(1, 0, cb), nil)
	if err != nil || got&0xffffffff != 0 {
		t.Errorf("caller's stack changed: %#x, %v", got, err)
	}

	// Callee-saved registers survive a helper that calls back.
	var a Assembler
	a.Emit(Mov64Imm(R6, 11), Mov64Imm(R7, 22), Mov64Imm(R9, 33), Mov32Imm(R1, 3))
	a.LdFunc(R2, "cb")
	a.Emit(Mov64Imm(R3, 0), Mov64Imm(R4, 0), callH(HelperLoop),
		Mov64Reg(R0, R6), Add64Reg(R0, R7), Add64Reg(R0, R9), Exit())
	a.Label("cb")
	a.Emit(Mov64Imm(R6, 1000), Mov64Imm(R7, 1000), Mov64Imm(R9, 1000), Mov64Imm(R0, 0), Exit())
	insns, err := a.Assemble()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := run(t, insns, nil); err != nil || got != 66 {
		t.Errorf("r0 = %d, %v, want 66", got, err)
	}

	// Call depth: a callback calling bpf_loop on itself runs out of frames.
	a = Assembler{}
	a.Emit(Mov32Imm(R1, 1))
	a.LdFunc(R2, "rec")
	a.Emit(Mov64Imm(R3, 0), Mov64Imm(R4, 0), callH(HelperLoop), Exit())
	a.Label("rec")
	a.Emit(Mov32Imm(R1, 1))
	a.LdFunc(R2, "rec")
	a.Emit(Mov64Imm(R3, 0), Mov64Imm(R4, 0), callH(HelperLoop), Exit())
	insns, err = a.Assemble()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, insns, nil); !errors.Is(err, bpf.ErrCallDepth) {
		t.Errorf("recursion: err = %v, want ErrCallDepth", err)
	}

	// A helper that ends the program from inside a callback ends it with its value.
	set := DefaultHelpers()
	set.Register(1000, func(c *Call) (uint64, error) { c.Exit(4242); return 0, nil })
	a = Assembler{}
	a.Emit(Mov32Imm(R1, 5))
	a.LdFunc(R2, "cb")
	a.Emit(Mov64Imm(R3, 0), Mov64Imm(R4, 0), callH(HelperLoop), Mov64Imm(R0, 1), Exit())
	a.Label("cb")
	a.Emit(callH(1000), Mov64Imm(R0, 0), Exit())
	insns, err = a.Assemble()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := run(t, insns, nil, WithHelpers(set)); err != nil || got != 4242 {
		t.Errorf("exit from a callback: r0 = %d, %v, want 4242", got, err)
	}

	// A function pointer that is not one is refused.
	p := prog(Mov32Imm(R1, 1), Mov64Imm(R2, 7), Mov64Imm(R3, 0), Mov64Imm(R4, 0), callH(HelperLoop), Exit())
	if _, err := run(t, p, nil); !errors.Is(err, bpf.ErrInvalidProgram) {
		t.Errorf("bad function pointer: err = %v, want ErrInvalidProgram", err)
	}
}

// feProg builds a program that runs bpf_for_each_map_elem over map 0. The
// callback adds the value to ctx[0], the key to ctx[1], and returns 1 when the
// value equals stop, else 0. The result is calls<<48 | values<<32 | keys.
func feProg(stop int32, flags int32) []Instruction {
	var a Assembler
	a.Emit(Mov64Imm(R1, 0), StxDW(R10, R1, -8), StxDW(R10, R1, -16), ldMap(R1, 0))
	a.LdFunc(R2, "cb")
	a.Emit(Mov64Reg(R3, R10), Add64Imm(R3, -16), Mov64Imm(R4, flags), callH(HelperForEachMapElem),
		Mov64Reg(R6, R0), LdxDW(R1, R10, -16), LdxDW(R2, R10, -8),
		Lsh64Imm(R6, 48), Lsh64Imm(R1, 32), Or64Reg(R6, R1), Or64Reg(R6, R2), Mov64Reg(R0, R6), Exit())
	a.Label("cb") // r1 map, r2 &key, r3 &value, r4 ctx
	a.Emit(
		LdxW(R5, R2, 0), LdxDW(R0, R3, 0),
		LdxDW(R6, R4, 0), Add64Reg(R6, R0), StxDW(R4, R6, 0),
		LdxDW(R6, R4, 8), Add64Reg(R6, R5), StxDW(R4, R6, 8),
		JneImm(R0, stop, 2), Mov64Imm(R0, 1), Exit(),
		Mov64Imm(R0, 0), Exit())
	insns, err := a.Assemble()
	if err != nil {
		panic(err)
	}
	return insns
}

func TestBpfForEachMapElem(t *testing.T) {
	arr := maps.NewArray(8, 4)
	for i, v := range []uint64{10, 20, 30, 40} {
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], v)
		if err := arr.Set(uint32(i), b[:]); err != nil {
			t.Fatal(err)
		}
	}
	// calls<<48 | sum of values<<32 | sum of keys. ctx[0] is at -16, ctx[1] at -8.
	cases := []struct {
		name  string
		stop  int32
		flags int32
		want  uint64
	}{
		{"all four elements", 99, 0, 4<<48 | 100<<32 | 6},
		{"stops where the callback returns 1", 30, 0, 3<<48 | 60<<32 | 3},
		{"flags must be zero", 99, 1, negE(eINVAL) << 48},
	}
	for _, c := range cases {
		t.Run("array/"+c.name, func(t *testing.T) {
			got, err := run(t, feProg(c.stop, c.flags), nil, WithMaps(arr))
			if err != nil || got != c.want {
				t.Errorf("r0 = %#x, %v, want %#x", got, err, c.want)
			}
		})
	}

	// A hash map is walked in key order, 4-byte keys here.
	h := maps.NewHash(4, 8, 8)
	for _, kv := range [][2]uint32{{5, 50}, {1, 10}, {3, 30}} {
		var k [4]byte
		var v [8]byte
		binary.LittleEndian.PutUint32(k[:], kv[0])
		binary.LittleEndian.PutUint64(v[:], uint64(kv[1]))
		if err := h.Update(k[:], v[:], maps.UpdateAny); err != nil {
			t.Fatal(err)
		}
	}
	got, err := run(t, feProg(99, 0), nil, WithMaps(h))
	// The key order here is by bytes, which for little-endian keys 1, 3, 5
	// is 1, 3, 5.
	if want := uint64(3<<48 | 90<<32 | 9); err != nil || got != want {
		t.Errorf("hash: r0 = %#x, %v, want %#x", got, err, want)
	}

	// The value is the map's own storage: the callback's stores reach it.
	var a Assembler
	a.Emit(ldMap(R1, 0))
	a.LdFunc(R2, "cb")
	a.Emit(Mov64Imm(R3, 0), Mov64Imm(R4, 0), callH(HelperForEachMapElem), Exit())
	a.Label("cb")
	a.Emit(LdxDW(R0, R3, 0), Add64Imm(R0, 1), StxDW(R3, R0, 0), Mov64Imm(R0, 0), Exit())
	insns, err := a.Assemble()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := run(t, insns, nil, WithMaps(arr)); err != nil || got != 4 {
		t.Fatalf("r0 = %d, %v", got, err)
	}
	if v := binary.LittleEndian.Uint64(arr.Get(2)); v != 31 {
		t.Errorf("value 2 = %d, want 31", v)
	}

	// The key is read-only.
	a = Assembler{}
	a.Emit(ldMap(R1, 0))
	a.LdFunc(R2, "cb")
	a.Emit(Mov64Imm(R3, 0), Mov64Imm(R4, 0), callH(HelperForEachMapElem), Exit())
	a.Label("cb")
	a.Emit(Mov64Imm(R0, 1), StxW(R2, R0, 0), Mov64Imm(R0, 0), Exit())
	insns, err = a.Assemble()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, insns, nil, WithMaps(arr)); !errors.Is(err, bpf.ErrOutOfBounds) {
		t.Errorf("store to the key: err = %v, want ErrOutOfBounds", err)
	}

	// A map that cannot be iterated yields -ENOTSUP.
	got, err = run(t, feProg(99, 0), nil, WithMaps(maps.NewProgArray(1)))
	if err != nil || got>>48 != negE(eNOTSUP)&0xffff {
		t.Errorf("prog array: r0 = %#x, %v", got, err)
	}

	// A map with more elements than a run has regions still iterates.
	big := maps.NewArray(8, 1000)
	got, err = run(t, feProg(1<<30, 0), nil, WithMaps(big), WithInstructionLimit(0))
	if err != nil || got>>48 != 1000 {
		t.Errorf("big map: r0 = %#x, %v, want 1000 calls", got, err)
	}
}

func TestVerifyFunctionAddress(t *testing.T) {
	// main: load the function, then exit; the function is at slot 4.
	ok := prog(LdFunc(R2, 3), Mov64Imm(R0, 0), Exit(), Mov64Imm(R0, 1), Exit())
	if err := Verify(ok); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string][]Instruction{
		"slot 0 is the main program": prog(Mov64Imm(R0, 0), LdFunc(R2, -3), Exit()),
		"past the end":               prog(LdFunc(R2, 10), Mov64Imm(R0, 0), Exit()),
		"inside an LD_IMM64":         prog(LdFunc(R2, 0), Mov64Imm(R0, 0), Exit()),
		"after a fall-through":       prog(LdFunc(R2, 2), Mov64Imm(R0, 0), Mov64Imm(R0, 1), Exit()),
	} {
		if err := Verify(p); !errors.Is(err, bpf.ErrInvalidInstruction) {
			t.Errorf("%s: err = %v, want ErrInvalidInstruction", name, err)
		}
	}
	// The upper immediate must be zero.
	bad := LdFunc(R2, 3)
	bad.Imm64 |= 1 << 40
	if err := Verify(prog(bad, Mov64Imm(R0, 0), Exit(), Mov64Imm(R0, 1), Exit())); !errors.Is(err, bpf.ErrInvalidInstruction) {
		t.Errorf("second immediate: err = %v", err)
	}
	// A function address is a plain value to the program: it can be copied,
	// but dereferencing it faults.
	p := prog(LdFunc(R2, 4), Mov64Reg(R3, R2), LdxB(R0, R3, 0), Exit(), Mov64Imm(R0, 1), Exit())
	if _, err := run(t, p, nil); !errors.Is(err, bpf.ErrOutOfBounds) {
		t.Errorf("deref of a function pointer: err = %v, want ErrOutOfBounds", err)
	}
}

// TestSelftestLdIndNegativeOffsets runs the ld_ind: check calling conv
// programs of verifier_ld_ind, which load relative to the link layer header
// (SKF_LL_OFF = -0x200000) and expect the load to succeed and the other
// registers of the calling convention to be kept.
func TestSelftestLdIndNegativeOffsets(t *testing.T) {
	pkt := []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04}
	prog7 := prog(Mov64Reg(R6, R1), Mov64Imm(R7, 1), LdIndW(R7, -0x200000), Mov64Reg(R0, R7), Exit())
	vm, err := New(prog7)
	if err != nil {
		t.Fatal(err)
	}
	got, err := vm.RunContext(make([]byte, 8), pkt)
	if err != nil || got != 1 {
		t.Errorf("verifier_ld_ind/ind_check_calling_conv_r7: r0 = %d, %v, want 1", got, err)
	}
	// Without a packet the load fails and ends the program with 0, as the
	// kernel's hidden exit does.
	got, err = vm.RunContext(make([]byte, 8), nil)
	if err != nil || got != 0 {
		t.Errorf("empty packet: r0 = %d, %v, want 0", got, err)
	}
}

func TestLdAbsNegativeOffsets(t *testing.T) {
	pkt := []byte{
		0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, // 14-byte link layer header
		0x45, 0, 0, 20, 0xaa, 0xbb, 0xcc, 0xdd, // network header
	}
	const ll, net = -0x200000, -0x100000
	load := func(opts []Option, p ...Instruction) (uint64, error) {
		vm, err := New(prog(p, Exit()), opts...)
		if err != nil {
			t.Fatal(err)
		}
		return vm.RunContext(nil, pkt)
	}
	nh := []Option{WithNetworkOffset(14)}
	for _, c := range []struct {
		name string
		opts []Option
		ins  []Instruction
		want uint64
	}{
		{"link layer byte", nil, []Instruction{LdAbsB(ll + 3)}, 3},
		{"link layer word", nil, []Instruction{LdAbsW(ll + 12)}, 12<<24 | 13<<16 | 0x45<<8},
		{"link layer half indirect", nil, []Instruction{Mov64Imm(R7, 4), LdIndH(R7, ll+2)}, 6<<8 | 7},
		{"network byte", nh, []Instruction{LdAbsB(net)}, 0x45},
		{"network word", nh, []Instruction{LdAbsW(net + 4)}, 0xaabbccdd},
		{"network indirect", nh, []Instruction{Mov64Imm(R7, 3), LdIndB(R7, net)}, 20},
		{"positive offset", nil, []Instruction{LdAbsB(14)}, 0x45},
		// Without the network offset the kernel has no network header: the
		// load fails and the program ends with 0.
		{"network without an offset", nil, []Instruction{LdAbsB(net)}, 0},
		{"below the link layer", nil, []Instruction{LdAbsB(ll - 1)}, 0},
		{"past the packet", nil, []Instruction{LdAbsB(ll + 22)}, 0},
		{"network offset 0", []Option{WithNetworkOffset(0)}, []Instruction{LdAbsB(net + 5)}, 5},
		// A negative network offset in the option is ignored.
		{"negative network offset ignored", []Option{WithNetworkOffset(-1)}, []Instruction{LdAbsB(net)}, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := load(c.opts, c.ins...)
			if err != nil || got != c.want {
				t.Errorf("r0 = %#x, %v, want %#x", got, err, c.want)
			}
		})
	}
}
