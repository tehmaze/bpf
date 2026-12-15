package ebpf

import (
	"encoding/binary"
	"errors"
	"math"
	"sync"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

const minI64 = uint64(1) << 63

func neg(v int64) uint64 { return uint64(v) }

func TestALU(t *testing.T) {
	type tc struct {
		name string
		w    int // 32 or 64
		op   ALUOp
		off  int16
		a, b uint64
		want uint64
	}
	cases := []tc{
		{"add64", 64, ALUAdd, 0, 1, 2, 3},
		{"add64 wrap", 64, ALUAdd, 0, math.MaxUint64, 1, 0},
		{"sub64 wrap", 64, ALUSub, 0, 0, 1, math.MaxUint64},
		{"mul64", 64, ALUMul, 0, 1 << 32, 1 << 32, 0},
		{"mul64 small", 64, ALUMul, 0, 6, 7, 42},
		{"div64", 64, ALUDiv, 0, 10, 3, 3},
		{"div64 unsigned big", 64, ALUDiv, 0, math.MaxUint64, 2, math.MaxInt64},
		{"div64 by zero", 64, ALUDiv, 0, 10, 0, 0},
		{"sdiv64", 64, ALUDiv, 1, neg(-10), 3, neg(-3)},
		{"sdiv64 by zero", 64, ALUDiv, 1, 10, 0, 0},
		{"sdiv64 min/-1", 64, ALUDiv, 1, minI64, neg(-1), minI64},
		{"sdiv64 by -1", 64, ALUDiv, 1, 5, neg(-1), neg(-5)},
		{"mod64", 64, ALUMod, 0, 10, 3, 1},
		{"mod64 by zero keeps dst", 64, ALUMod, 0, 10, 0, 10},
		{"smod64", 64, ALUMod, 1, neg(-10), 3, neg(-1)},
		{"smod64 neg divisor", 64, ALUMod, 1, 10, neg(-3), 1},
		{"smod64 min%-1", 64, ALUMod, 1, minI64, neg(-1), 0},
		{"smod64 by zero keeps dst", 64, ALUMod, 1, neg(-10), 0, neg(-10)},
		{"or64", 64, ALUOr, 0, 0xf0, 0x0f, 0xff},
		{"and64", 64, ALUAnd, 0, 0xf0, 0x3c, 0x30},
		{"xor64", 64, ALUXor, 0, 0xff, 0x0f, 0xf0},
		{"lsh64", 64, ALULsh, 0, 1, 63, minI64},
		{"lsh64 masked 64", 64, ALULsh, 0, 1, 64, 1},
		{"lsh64 masked 65", 64, ALULsh, 0, 1, 65, 2},
		{"lsh64 masked huge", 64, ALULsh, 0, 1, 1<<32 | 3, 8},
		{"rsh64", 64, ALURsh, 0, minI64, 63, 1},
		{"rsh64 masked", 64, ALURsh, 0, 8, 67, 1},
		{"arsh64", 64, ALUArsh, 0, minI64, 63, math.MaxUint64},
		{"arsh64 masked 64", 64, ALUArsh, 0, minI64, 64, minI64},
		{"mov64", 64, ALUMov, 0, 111, 0xdead_beef_cafe, 0xdead_beef_cafe},
		{"movsx64 8", 64, ALUMov, 8, 0, 0x80, neg(-128)},
		{"movsx64 8 truncates", 64, ALUMov, 8, 0, 0x17f, 0x7f},
		{"movsx64 16", 64, ALUMov, 16, 0, 0x8000, neg(-32768)},
		{"movsx64 32", 64, ALUMov, 32, 0, 0x8000_0000, 0xffff_ffff_8000_0000},
		{"movsx64 32 positive", 64, ALUMov, 32, 0, 0x1_7fff_ffff, 0x7fff_ffff},

		{"add32", 32, ALUAdd, 0, 1, 2, 3},
		{"add32 wrap zero-extends", 32, ALUAdd, 0, 0xffff_ffff, 1, 0},
		{"add32 ignores upper", 32, ALUAdd, 0, 0x1_0000_0005, 1, 6},
		{"sub32 wrap", 32, ALUSub, 0, 0, 1, 0xffff_ffff},
		{"mul32", 32, ALUMul, 0, 0x1_0000_0003, 5, 15},
		{"div32", 32, ALUDiv, 0, 0xffff_ffff_0000_000a, 3, 3},
		{"div32 by zero", 32, ALUDiv, 0, 10, 0, 0},
		{"div32 divisor upper ignored", 32, ALUDiv, 0, 10, 1 << 32, 0},
		{"sdiv32", 32, ALUDiv, 1, 0xffff_fff6, 3, 0xffff_fffd},
		{"sdiv32 min/-1", 32, ALUDiv, 1, 0xffff_ffff_8000_0000, 0xffff_ffff, 0x8000_0000},
		{"sdiv32 by zero", 32, ALUDiv, 1, 10, 0, 0},
		{"mod32", 32, ALUMod, 0, 10, 3, 1},
		{"mod32 by zero zero-extends dst", 32, ALUMod, 0, 0xdead_beef_0000_0007, 0, 7},
		{"smod32", 32, ALUMod, 1, 0xffff_fff9, 3, 0xffff_ffff},
		{"smod32 min%-1", 32, ALUMod, 1, 0x8000_0000, 0xffff_ffff, 0},
		{"smod32 by zero zero-extends dst", 32, ALUMod, 1, 0xdead_beef_ffff_fff9, 0, 0xffff_fff9},
		{"or32", 32, ALUOr, 0, 0xffff_0000_0000_00f0, 0x0f, 0xff},
		{"and32", 32, ALUAnd, 0, 0xffff_ffff_ffff_ffff, 0x3c, 0x3c},
		{"xor32", 32, ALUXor, 0, 0xff, 0xff, 0},
		{"lsh32", 32, ALULsh, 0, 1, 31, 0x8000_0000},
		{"lsh32 masked 32", 32, ALULsh, 0, 1, 32, 1},
		{"lsh32 masked 33", 32, ALULsh, 0, 1, 33, 2},
		{"lsh32 drops overflow", 32, ALULsh, 0, 0xffff_ffff, 4, 0xffff_fff0},
		{"rsh32", 32, ALURsh, 0, 0xffff_ffff_8000_0000, 31, 1},
		{"rsh32 masked", 32, ALURsh, 0, 0x8000_0000, 63, 1},
		{"arsh32", 32, ALUArsh, 0, 0x8000_0000, 31, 0xffff_ffff},
		{"arsh32 masked 32", 32, ALUArsh, 0, 0x8000_0000, 32, 0x8000_0000},
		{"mov32 zero-extends", 32, ALUMov, 0, math.MaxUint64, 0x1_0000_0001, 1},
		{"movsx32 8", 32, ALUMov, 8, 0, 0x80, 0xffff_ff80},
		{"movsx32 16", 32, ALUMov, 16, 0, 0x8000, 0xffff_8000},
		{"movsx32 16 positive", 32, ALUMov, 16, 0, 0x1_7fff, 0x7fff},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var in Instruction
			if c.w == 64 {
				in = withOff(alu64X(c.op, R0, R1), c.off)
			} else {
				in = withOff(alu32X(c.op, R0, R1), c.off)
			}
			got, err := run(t, prog(ld64(R0, c.a), ld64(R1, c.b), in, exit()), nil)
			if err != nil {
				t.Fatal(err)
			}
			if got != c.want {
				t.Fatalf("got %#x, want %#x", got, c.want)
			}
			// The K form with an immediate that sign-extends to b must agree.
			if c.op == ALUMov && c.off != 0 {
				return // sign-extending moves have no K form
			}
			if int64(c.b) < math.MinInt32 || int64(c.b) > math.MaxInt32 {
				return
			}
			var ink Instruction
			if c.w == 64 {
				ink = withOff(alu64K(c.op, R0, int32(c.b)), c.off)
			} else {
				ink = withOff(alu32K(c.op, R0, int32(c.b)), c.off)
			}
			got, err = run(t, prog(ld64(R0, c.a), ink, exit()), nil)
			if err != nil {
				t.Fatal(err)
			}
			if got != c.want {
				t.Fatalf("K form: got %#x, want %#x", got, c.want)
			}
		})
	}
}

func TestALUImmediateExtension(t *testing.T) {
	// 64-bit ops sign-extend the immediate, 32-bit ops use its 32 bits.
	got, _ := run(t, prog(movK(R0, 0), alu64K(ALUAdd, R0, -1), exit()), nil)
	if got != math.MaxUint64 {
		t.Errorf("add64 -1: %#x", got)
	}
	got, _ = run(t, prog(movK(R0, 0), alu32K(ALUAdd, R0, -1), exit()), nil)
	if got != 0xffff_ffff {
		t.Errorf("add32 -1: %#x", got)
	}
	got, _ = run(t, prog(movK(R0, -1), exit()), nil)
	if got != math.MaxUint64 {
		t.Errorf("mov64 -1: %#x", got)
	}
	got, _ = run(t, prog(movK(R0, 1), alu64K(ALULsh, R0, 65), exit()), nil)
	if got != 2 {
		t.Errorf("lsh64 imm 65: %#x", got)
	}
	got, _ = run(t, prog(movK(R0, 1), alu32K(ALULsh, R0, 33), exit()), nil)
	if got != 2 {
		t.Errorf("lsh32 imm 33: %#x", got)
	}
}

func TestNeg(t *testing.T) {
	cases := []struct {
		name string
		in   Instruction
		a    uint64
		want uint64
	}{
		{"neg64", alu64K(ALUNeg, R0, 0), 1, math.MaxUint64},
		{"neg64 min", alu64K(ALUNeg, R0, 0), minI64, minI64},
		{"neg32", alu32K(ALUNeg, R0, 0), 1, 0xffff_ffff},
		{"neg32 zero-extends", alu32K(ALUNeg, R0, 0), 0xffff_ffff_0000_0001, 0xffff_ffff},
		{"neg32 zero", alu32K(ALUNeg, R0, 0), 0, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := run(t, prog(ld64(R0, c.a), c.in, exit()), nil)
			if err != nil || got != c.want {
				t.Fatalf("got %#x, %v; want %#x", got, err, c.want)
			}
		})
	}
}

func TestEndian(t *testing.T) {
	const v = 0xaabb_ccdd_1122_3344
	cases := []struct {
		name string
		in   Instruction
		want uint64
	}{
		{"to_le16", endian(ClassALU, SourceK, R0, 16), 0x3344},
		{"to_le32", endian(ClassALU, SourceK, R0, 32), 0x1122_3344},
		{"to_le64", endian(ClassALU, SourceK, R0, 64), v},
		{"to_be16", endian(ClassALU, SourceX, R0, 16), 0x4433},
		{"to_be32", endian(ClassALU, SourceX, R0, 32), 0x4433_2211},
		{"to_be64", endian(ClassALU, SourceX, R0, 64), 0x4433_2211_ddcc_bbaa},
		{"bswap16", endian(ClassALU64, SourceK, R0, 16), 0x4433},
		{"bswap32", endian(ClassALU64, SourceK, R0, 32), 0x4433_2211},
		{"bswap64", endian(ClassALU64, SourceK, R0, 64), 0x4433_2211_ddcc_bbaa},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := run(t, prog(ld64(R0, v), c.in, exit()), nil)
			if err != nil || got != c.want {
				t.Fatalf("got %#x, %v; want %#x", got, err, c.want)
			}
		})
	}
}

func TestJumps(t *testing.T) {
	type tc struct {
		name         string
		op           JumpOp
		a, b         uint64
		want64, want bool // taken for JMP and JMP32
	}
	cases := []tc{
		{"jeq", JumpEQ, 5, 5, true, true},
		{"jeq upper differs", JumpEQ, 0x1_0000_0005, 5, false, true},
		{"jne", JumpNE, 5, 6, true, true},
		{"jne upper differs", JumpNE, 0x1_0000_0005, 5, true, false},
		{"jgt", JumpGT, 2, 1, true, true},
		{"jgt equal", JumpGT, 1, 1, false, false},
		{"jgt unsigned", JumpGT, math.MaxUint64, 1, true, true},
		{"jgt upper", JumpGT, 1 << 32, 1, true, false},
		{"jge equal", JumpGE, 1, 1, true, true},
		{"jge less", JumpGE, 0, 1, false, false},
		{"jlt", JumpLT, 1, 2, true, true},
		{"jlt unsigned", JumpLT, math.MaxUint64, 1, false, false},
		{"jlt upper", JumpLT, 1 << 32, 1 << 33, true, false},
		{"jle equal", JumpLE, 3, 3, true, true},
		{"jle greater", JumpLE, 4, 3, false, false},
		{"jset no overlap", JumpSET, 3, 4, false, false},
		{"jset overlap", JumpSET, 3, 1, true, true},
		{"jset upper", JumpSET, 1 << 32, 1 << 32, true, false},
		{"jsgt neg", JumpSGT, neg(-1), 1, false, false},
		{"jsgt pos", JumpSGT, 1, neg(-1), true, true},
		{"jsgt 32-bit sign", JumpSGT, 0xffff_ffff, 1, true, false},
		{"jsge equal", JumpSGE, neg(-5), neg(-5), true, true},
		{"jsge less", JumpSGE, neg(-6), neg(-5), false, false},
		{"jsge 32-bit sign", JumpSGE, 0xffff_ffff, 0, true, false},
		{"jslt neg", JumpSLT, neg(-1), 1, true, true},
		{"jslt 32-bit sign", JumpSLT, 0xffff_ffff, 0, false, true},
		{"jsle equal", JumpSLE, 7, 7, true, true},
		{"jsle min", JumpSLE, minI64, neg(-1), true, false},
		{"jsle 32-bit sign", JumpSLE, 0x1_8000_0000, 0, false, true},
	}
	for _, c := range cases {
		for _, w32 := range []bool{false, true} {
			name := c.name + "/64"
			want := c.want64
			mk := jmpX
			if w32 {
				name = c.name + "/32"
				want = c.want
				mk = jmp32X
			}
			t.Run(name, func(t *testing.T) {
				p := prog(ld64(R1, c.a), ld64(R2, c.b), movK(R0, 1), mk(c.op, R1, R2, 1), movK(R0, 0), exit())
				got, err := run(t, p, nil)
				if err != nil {
					t.Fatal(err)
				}
				if (got == 1) != want {
					t.Fatalf("taken = %v, want %v", got == 1, want)
				}
			})
		}
	}
}

func TestJumpImmediate(t *testing.T) {
	// Immediates are sign-extended for JMP and compared as 32 bits for JMP32.
	for _, c := range []struct {
		name string
		in   Instruction
	}{
		{"jeq64 -1", jmpK(JumpEQ, R1, -1, 1)},
		{"jeq32 -1", jmp32K(JumpEQ, R1, -1, 1)},
		{"jsgt64", jmpK(JumpSGT, R1, -2, 1)},
	} {
		got, err := run(t, prog(ld64(R1, math.MaxUint64), movK(R0, 1), c.in, movK(R0, 0), exit()), nil)
		if err != nil || got != 1 {
			t.Errorf("%s: got %d, %v", c.name, got, err)
		}
	}
	got, _ := run(t, prog(ld64(R1, 0xffff_ffff), movK(R0, 1), jmpK(JumpEQ, R1, -1, 1), movK(R0, 0), exit()), nil)
	if got != 0 {
		t.Error("jeq64 with imm -1 must not match 0xffffffff")
	}
}

func TestGoto(t *testing.T) {
	got, err := run(t, prog(movK(R0, 1), ja(1), movK(R0, 2), exit()), nil)
	if err != nil || got != 1 {
		t.Errorf("ja forward: %d, %v", got, err)
	}
	got, err = run(t, prog(movK(R0, 1), gotol(1), movK(R0, 2), exit()), nil)
	if err != nil || got != 1 {
		t.Errorf("gotol forward: %d, %v", got, err)
	}
	// gotol with an offset beyond 16 bits.
	body := []Instruction{movK(R0, 1), gotol(70000)}
	for i := 0; i < 70000; i++ {
		body = append(body, movK(R0, 2))
	}
	body = append(body, exit())
	got, err = run(t, body, nil)
	if err != nil || got != 1 {
		t.Errorf("gotol far: %d, %v", got, err)
	}
	// Backward jump over an LD_IMM64 counts raw slots.
	got, err = run(t, prog(movK(R0, 0), ld64(R1, 3), alu64K(ALUAdd, R0, 1), jmpX(JumpLT, R0, R1, -2), exit()), nil)
	if err != nil || got != 3 {
		t.Errorf("loop: %d, %v", got, err)
	}
}

func TestEntryRegisters(t *testing.T) {
	mem := []byte{1, 2, 3, 4, 5}
	got, _ := run(t, prog(movX(R0, R2), exit()), mem)
	if got != 5 {
		t.Errorf("r2 = %d, want 5", got)
	}
	got, _ = run(t, prog(ldx(SizeB, R0, R1, 4), exit()), mem)
	if got != 5 {
		t.Errorf("mem[4] via r1 = %d", got)
	}
	got, _ = run(t, prog(movX(R0, R1), exit()), nil)
	if got != 0 {
		t.Errorf("r1 with empty mem = %#x, want 0", got)
	}
	got, _ = run(t, prog(movX(R0, R10), exit()), nil)
	if got != uint64(regionStack0)<<32|stackSize {
		t.Errorf("r10 = %#x", got)
	}
	vm, _ := New(prog(movX(R0, R3), alu64X(ALUAdd, R0, R4), alu64X(ALUAdd, R0, R5), alu64X(ALUAdd, R0, R2), exit()))
	got, _ = vm.RunContext([]byte{1}, []byte{2})
	if got != 0 {
		t.Errorf("r2-r5 on RunContext = %d, want 0", got)
	}
}

func TestMemoryAccess(t *testing.T) {
	mem := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x88, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x80}
	cases := []struct {
		name string
		in   Instruction
		want uint64
	}{
		{"ldxb", ldx(SizeB, R0, R1, 0), 0x01},
		{"ldxh", ldx(SizeH, R0, R1, 0), 0x0201},
		{"ldxw", ldx(SizeW, R0, R1, 0), 0x04030201},
		{"ldxdw", ldx(SizeDW, R0, R1, 0), 0x88070605_04030201},
		{"ldxb off", ldx(SizeB, R0, R1, 7), 0x88},
		{"ldxdw last", ldx(SizeDW, R0, R1, 8), 0x80000000_ffffffff},
		{"ldxsxb", ldxsx(SizeB, R0, R1, 7), neg(-120)},
		{"ldxsxb positive", ldxsx(SizeB, R0, R1, 0), 1},
		{"ldxsxh", ldxsx(SizeH, R0, R1, 8), neg(-1)},
		{"ldxsxw", ldxsx(SizeW, R0, R1, 12), 0xffff_ffff_8000_0000},
		{"ldxsxw positive", ldxsx(SizeW, R0, R1, 0), 0x04030201},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := run(t, prog(c.in, exit()), mem)
			if err != nil || got != c.want {
				t.Fatalf("got %#x, %v; want %#x", got, err, c.want)
			}
		})
	}
}

func TestStores(t *testing.T) {
	mem := make([]byte, 16)
	_, err := run(t, prog(
		ld64(R2, 0x1122334455667788),
		stx(SizeDW, R1, R2, 0),
		stx(SizeW, R1, R2, 8),
		stx(SizeH, R1, R2, 12),
		stx(SizeB, R1, R2, 14),
		movK(R0, 0), exit()), mem)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x88, 0x77, 0x66, 0x55, 0x88, 0x77, 0x88, 0}
	if string(mem) != string(want) {
		t.Fatalf("mem = % x, want % x", mem, want)
	}
	// ST sign-extends the immediate and truncates to the access size.
	_, err = run(t, prog(
		st(SizeDW, R1, 0, -1),
		st(SizeW, R1, 8, 0x01020304),
		st(SizeH, R1, 12, -2),
		st(SizeB, R1, 14, 0x1ff),
		movK(R0, 0), exit()), mem)
	if err != nil {
		t.Fatal(err)
	}
	want = []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 4, 3, 2, 1, 0xfe, 0xff, 0xff, 0x00}
	if string(mem) != string(want) {
		t.Fatalf("mem = % x, want % x", mem, want)
	}
}

func TestStack(t *testing.T) {
	// The frame pointer addresses the top of a 512 byte stack.
	got, err := run(t, prog(
		st(SizeDW, R10, -8, 1234),
		st(SizeDW, R10, -512, 99),
		ldx(SizeDW, R0, R10, -8),
		ldx(SizeDW, R2, R10, -512),
		alu64X(ALUAdd, R0, R2),
		exit()), nil)
	if err != nil || got != 1234+99 {
		t.Fatalf("got %d, %v", got, err)
	}
	// Stack starts zeroed on every run.
	vm, _ := New(prog(ldx(SizeDW, R0, R10, -8), st(SizeDW, R10, -8, 77), exit()))
	for i := 0; i < 3; i++ {
		if got, err := vm.Run(nil); err != nil || got != 0 {
			t.Fatalf("run %d: %d, %v", i, got, err)
		}
	}
}

func TestOutOfBounds(t *testing.T) {
	mem := make([]byte, 8)
	cases := []struct {
		name string
		prog []Instruction
		mem  []byte
		pc   int
	}{
		{"read past end", prog(ldx(SizeW, R0, R1, 6), exit()), mem, 0},
		{"read dw past end", prog(ldx(SizeDW, R0, R1, 1), exit()), mem, 0},
		{"read before start", prog(ldx(SizeB, R0, R1, -1), exit()), mem, 0},
		{"read far", prog(ldx(SizeB, R0, R1, math.MaxInt16), exit()), mem, 0},
		{"write past end", prog(movK(R2, 1), stx(SizeH, R1, R2, 7), exit()), mem, 1},
		{"st past end", prog(st(SizeB, R1, 8, 1), exit()), mem, 0},
		{"write before start", prog(st(SizeB, R1, -1, 1), exit()), mem, 0},
		{"pointer wanders", prog(alu64K(ALUAdd, R1, 8), ldx(SizeB, R0, R1, 0), exit()), mem, 1},
		{"pointer wraps below region", prog(alu64K(ALUSub, R1, 1), ldx(SizeB, R0, R1, 0), exit()), mem, 1},
		{"stack overflow", prog(ldx(SizeB, R0, R10, 0), exit()), nil, 0},
		{"stack overflow dw", prog(ldx(SizeDW, R0, R10, -4), exit()), nil, 0},
		{"stack underflow", prog(ldx(SizeB, R0, R10, -513), exit()), nil, 0},
		{"stack write overflow", prog(st(SizeW, R10, 0, 1), exit()), nil, 0},
		{"stack write underflow", prog(st(SizeDW, R10, -520, 1), exit()), nil, 0},
		{"null read", prog(movK(R1, 0), ldx(SizeB, R0, R1, 0), exit()), mem, 1},
		{"null read empty mem", prog(ldx(SizeB, R0, R1, 0), exit()), nil, 0},
		{"null write", prog(movK(R1, 0), st(SizeDW, R1, 0, 1), exit()), mem, 1},
		{"null + small offset", prog(movK(R1, 0), ldx(SizeB, R0, R1, 5), exit()), mem, 1},
		{"unmapped region", prog(ld64(R1, 3<<32), ldx(SizeB, R0, R1, 0), exit()), mem, 2},
		{"huge region", prog(ld64(R1, math.MaxUint64), ldx(SizeB, R0, R1, 0), exit()), mem, 2},
		{"packet is read-only", prog(ld64(R1, regionPacket<<32), st(SizeB, R1, 0, 1), exit()), mem, 2},
		{"atomic on packet", prog(ld64(R1, regionPacket<<32), movK(R2, 1), atomicOp(SizeDW, AtomicAdd, R1, R2, 0), exit()), mem, 3},
		{"atomic past end", prog(movK(R2, 1), atomicOp(SizeDW, AtomicAdd, R1, R2, 4), exit()), mem, 1},
		{"atomic null", prog(movK(R1, 0), movK(R2, 1), atomicOp(SizeW, AtomicXchg, R1, R2, 0), exit()), mem, 2},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			vm, err := New(c.prog)
			if err != nil {
				t.Fatal(err)
			}
			_, err = vm.Run(c.mem)
			wantErrAt(t, err, bpf.ErrOutOfBounds, c.pc)
		})
	}
}

func TestPacketRegion(t *testing.T) {
	pkt := []byte{9, 8, 7}
	vm, _ := New(prog(ld64(R1, regionPacket<<32), ldx(SizeB, R0, R1, 2), exit()))
	got, err := vm.RunContext([]byte{1}, pkt)
	if err != nil || got != 7 {
		t.Fatalf("got %d, %v", got, err)
	}
	// ctx is writable, but the packet is untouched by stores to ctx.
	vm, _ = New(prog(st(SizeB, R1, 0, 5), movK(R0, 0), exit()))
	ctx := []byte{1}
	if _, err := vm.RunContext(ctx, pkt); err != nil || ctx[0] != 5 {
		t.Fatalf("ctx write: %v %v", ctx, err)
	}
}

func TestLegacyPacketLoads(t *testing.T) {
	pkt := []byte{1, 2, 3, 4, 5, 6}
	cases := []struct {
		name string
		prog []Instruction
		want uint64
	}{
		{"abs w", prog(ldAbs(SizeW, 0), exit()), 0x01020304},
		{"abs h", prog(ldAbs(SizeH, 1), exit()), 0x0203},
		{"abs b", prog(ldAbs(SizeB, 5), exit()), 6},
		{"abs last word", prog(ldAbs(SizeW, 2), exit()), 0x03040506},
		{"ind h", prog(movK(R6, 2), ldInd(SizeH, R6, 1), exit()), 0x0405},
		{"ind b negative index", prog(movK(R6, -1), ldInd(SizeB, R6, 3), exit()), 3},
		{"ind uses 32 bit sum", prog(ld64(R6, 1<<32|1), ldInd(SizeB, R6, 1), exit()), 3},
		{"abs oob exits with r0=0", prog(movK(R0, 99), ldAbs(SizeW, 3), movK(R0, 5), exit()), 0},
		{"abs negative", prog(movK(R0, 99), ldAbs(SizeB, -1), movK(R0, 5), exit()), 0},
		{"abs far", prog(movK(R0, 99), ldAbs(SizeB, math.MaxInt32), movK(R0, 5), exit()), 0},
		{"ind oob", prog(movK(R0, 99), movK(R6, 5), ldInd(SizeH, R6, 0), movK(R0, 5), exit()), 0},
		{"ind negative", prog(movK(R0, 99), movK(R6, -9), ldInd(SizeB, R6, 0), movK(R0, 5), exit()), 0},
		{"clobbers r1-r5", prog(movK(R1, 1), movK(R2, 1), movK(R3, 1), movK(R4, 1), movK(R5, 1),
			ldAbs(SizeB, 0), alu64X(ALUAdd, R0, R1), alu64X(ALUAdd, R0, R2), alu64X(ALUAdd, R0, R3),
			alu64X(ALUAdd, R0, R4), alu64X(ALUAdd, R0, R5), exit()), 1},
		{"preserves r6-r9", prog(movK(R6, 10), ldAbs(SizeB, 0), alu64X(ALUAdd, R0, R6), exit()), 11},
		{"oob inside callee ends program", prog(
			movK(R0, 7), call(2), movK(R0, 5), exit(),
			ldAbs(SizeW, 100), movK(R0, 6), exit()), 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			vm, err := New(c.prog)
			if err != nil {
				t.Fatal(err)
			}
			got, err := vm.RunContext(nil, pkt)
			if err != nil || got != c.want {
				t.Fatalf("got %d, %v; want %d", got, err, c.want)
			}
		})
	}
	// Run exposes mem as the packet; no packet at all is simply out of bounds.
	vm, _ := New(prog(ldAbs(SizeB, 0), exit()))
	if got, err := vm.Run([]byte{42}); err != nil || got != 42 {
		t.Errorf("Run: %d, %v", got, err)
	}
	if got, err := vm.RunContext([]byte{42}, nil); err != nil || got != 0 {
		t.Errorf("no packet: %d, %v", got, err)
	}
}

func TestAtomics(t *testing.T) {
	type tc struct {
		name     string
		sz       Size
		op       AtomicOp
		mem0     uint64 // initial memory
		src, r0  uint64 // initial src (r2) and r0
		wantMem  uint64
		wantSrc  uint64 // r2 after
		wantR0   uint64
		wantSize int
	}
	cases := []tc{
		{"add dw", SizeDW, AtomicAdd, 10, 5, 0, 15, 5, 0, 8},
		{"add fetch dw", SizeDW, AtomicAdd | AtomicFetch, 10, 5, 0, 15, 10, 0, 8},
		{"add dw wraps", SizeDW, AtomicAdd, math.MaxUint64, 2, 0, 1, 2, 0, 8},
		{"or dw", SizeDW, AtomicOr, 0xf0, 0x0f, 0, 0xff, 0x0f, 0, 8},
		{"or fetch dw", SizeDW, AtomicOr | AtomicFetch, 0xf0, 0x0f, 0, 0xff, 0xf0, 0, 8},
		{"and dw", SizeDW, AtomicAnd, 0xff, 0x3c, 0, 0x3c, 0x3c, 0, 8},
		{"and fetch dw", SizeDW, AtomicAnd | AtomicFetch, 0xff, 0x3c, 0, 0x3c, 0xff, 0, 8},
		{"xor dw", SizeDW, AtomicXor, 0xff, 0x0f, 0, 0xf0, 0x0f, 0, 8},
		{"xor fetch dw", SizeDW, AtomicXor | AtomicFetch, 0xff, 0x0f, 0, 0xf0, 0xff, 0, 8},
		{"xchg dw", SizeDW, AtomicXchg, 7, 9, 3, 9, 7, 3, 8},
		{"cmpxchg dw match", SizeDW, AtomicCmpXchg, 7, 9, 7, 9, 9, 7, 8},
		{"cmpxchg dw mismatch", SizeDW, AtomicCmpXchg, 7, 9, 1, 7, 9, 7, 8},

		{"add w", SizeW, AtomicAdd, 0xffff_ffff, 2, 0, 1, 2, 0, 4},
		{"add w ignores src upper", SizeW, AtomicAdd, 1, 0xdead_0000_0002, 0, 3, 0xdead_0000_0002, 0, 4},
		{"add fetch w zero-extends", SizeW, AtomicAdd | AtomicFetch, 0xffff_ffff, 2, 0, 1, 0xffff_ffff, 0, 4},
		{"or fetch w", SizeW, AtomicOr | AtomicFetch, 0xf0, 0xffff_ffff_0000_000f, 0, 0xff, 0xf0, 0, 4},
		{"and w", SizeW, AtomicAnd, 0xffff_ffff, 0xffff_0000_0000_ffff, 0, 0xffff, 0xffff_0000_0000_ffff, 0, 4},
		{"xor fetch w", SizeW, AtomicXor | AtomicFetch, 0xffff_ffff, 0xffff_ffff, 0, 0, 0xffff_ffff, 0, 4},
		{"xchg w", SizeW, AtomicXchg, 0x8000_0000, 0x1_0000_0001, 0, 1, 0x8000_0000, 0, 4},
		{"cmpxchg w match compares low half", SizeW, AtomicCmpXchg, 7, 9, 0xffff_ffff_0000_0007, 9, 9, 7, 4},
		{"cmpxchg w mismatch zero-extends r0", SizeW, AtomicCmpXchg, 0x8000_0000, 9, 1, 0x8000_0000, 9, 0x8000_0000, 4},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			mem := make([]byte, 16)
			// Sentinel bytes around the operand must stay untouched.
			for i := range mem {
				mem[i] = 0xaa
			}
			binary.LittleEndian.PutUint64(mem[0:], c.mem0)
			if c.sz == SizeW {
				binary.LittleEndian.PutUint32(mem[0:], uint32(c.mem0))
				for i := 4; i < 8; i++ {
					mem[i] = 0xaa
				}
			}
			base := prog(ld64(R0, c.r0), ld64(R2, c.src), atomicOp(c.sz, c.op, R1, R2, 0))
			// Return r2 in the high half is not possible, so run three programs.
			for _, ret := range []struct {
				reg  Register
				want uint64
			}{{R0, c.wantR0}, {R2, c.wantSrc}} {
				m := append([]byte(nil), mem...)
				got, err := run(t, prog(base, movX(R0, ret.reg), exit()), m)
				if err != nil {
					t.Fatal(err)
				}
				if got != ret.want {
					t.Fatalf("r%d = %#x, want %#x", ret.reg, got, ret.want)
				}
				var gotMem uint64
				if c.sz == SizeW {
					gotMem = uint64(binary.LittleEndian.Uint32(m))
					for i := 4; i < 16; i++ {
						if m[i] != 0xaa {
							t.Fatalf("byte %d clobbered", i)
						}
					}
				} else {
					gotMem = binary.LittleEndian.Uint64(m)
				}
				if gotMem != c.wantMem {
					t.Fatalf("mem = %#x, want %#x", gotMem, c.wantMem)
				}
			}
		})
	}
}

func TestMovsxAlias(t *testing.T) {
	// movsx reads the source register, not the destination.
	got, err := run(t, prog(movK(R0, 0), movK(R1, 0x80), withOff(alu64X(ALUMov, R0, R1), 8), exit()), nil)
	if err != nil || got != neg(-128) {
		t.Fatalf("got %#x, %v", got, err)
	}
}

func TestCallPreservesCalleeSaved(t *testing.T) {
	p := prog(
		movK(R6, 1), movK(R7, 2), movK(R8, 3), movK(R9, 4),
		st(SizeDW, R10, -8, 1111), // caller's stack
		call(7),                   // -> 10
		// Combine r6..r9: r6 + 10*r7 + 100*r8 + 1000*r9, plus the stack slot.
		alu64K(ALUMul, R7, 10), alu64K(ALUMul, R8, 100), alu64K(ALUMul, R9, 1000),
		alu64X(ALUAdd, R6, R7), alu64X(ALUAdd, R6, R8), alu64X(ALUAdd, R6, R9),
		ldx(SizeDW, R0, R10, -8), // 1111, untouched by the callee's own frame
		alu64X(ALUAdd, R0, R6),
		exit(),
		// callee (slot 10): clobber everything.
		movK(R6, 99), movK(R7, 99), movK(R8, 99), movK(R9, 99),
		st(SizeDW, R10, -8, 5555),
		movK(R0, 0),
		exit(),
	)
	// Fix the call: callee starts after the main program's exit.
	for i, in := range p {
		if in.Op == OpCall {
			// slots: callee index in p is len(main)=15; call at 5 -> rel = 15-5-1.
			p[i].Imm = 15 - 5 - 1
		}
	}
	got, err := run(t, p, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := uint64(1111 + 4321); got != want {
		t.Fatalf("got %d, want %d", got, want)
	}
}

func TestCallArgumentsAndReturn(t *testing.T) {
	// r1-r5 pass through, r0 returns. The callee reads the caller's stack
	// through a pointer.
	p := prog(
		st(SizeDW, R10, -16, 40),
		movX(R1, R10), alu64K(ALUAdd, R1, -16),
		movK(R2, 2),
		call(1), // -> 6
		exit(),
		// callee
		ldx(SizeDW, R0, R1, 0),
		alu64X(ALUAdd, R0, R2),
		exit(),
	)
	got, err := run(t, p, nil)
	if err != nil || got != 42 {
		t.Fatalf("got %d, %v", got, err)
	}
}

func TestStaleCalleeStack(t *testing.T) {
	// A pointer into a callee's stack must not survive the return.
	p := prog(
		call(2), // -> 3
		ldx(SizeB, R0, R0, -1),
		exit(),
		movX(R0, R10),
		exit(),
	)
	_, err := run(t, p, nil)
	wantErrAt(t, err, bpf.ErrOutOfBounds, 1)
}

func recursion(n int32) []Instruction {
	return prog(
		movK(R1, n),
		call(1), // -> 3
		exit(),
		movK(R0, 7),
		jmpK(JumpEQ, R1, 0, 3), // -> 8
		alu64K(ALUSub, R1, 1),
		call(-4), // 6+1-4 = 3
		exit(),
		exit(),
	)
}

func TestCallDepth(t *testing.T) {
	// Eight frames in total: main plus seven nested calls.
	got, err := run(t, recursion(6), nil)
	if err != nil || got != 7 {
		t.Fatalf("depth 8: %d, %v", got, err)
	}
	_, err = run(t, recursion(7), nil)
	wantErrAt(t, err, bpf.ErrCallDepth, 6)
	_, err = run(t, recursion(100000), nil)
	wantErrAt(t, err, bpf.ErrCallDepth, 6)
}

func TestInstructionLimit(t *testing.T) {
	loop := prog(movK(R0, 0), ja(-1))
	_, err := run(t, loop, nil, WithInstructionLimit(1000))
	if !errors.Is(err, bpf.ErrInstructionLimit) {
		t.Fatalf("err = %v", err)
	}
	// The budget counts executed instructions exactly.
	p := prog(movK(R0, 1), movK(R0, 2), movK(R0, 3), exit())
	if got, err := run(t, p, nil, WithInstructionLimit(4)); err != nil || got != 3 {
		t.Fatalf("limit 4: %d, %v", got, err)
	}
	_, err = run(t, p, nil, WithInstructionLimit(3))
	wantErrAt(t, err, bpf.ErrInstructionLimit, 3)
	// ld64 counts once.
	if got, err := run(t, prog(ld64(R0, 9), exit()), nil, WithInstructionLimit(2)); err != nil || got != 9 {
		t.Fatalf("ld64 limit: %d, %v", got, err)
	}
	// Default limit is one million; 0 means unlimited.
	count := prog(ld64(R0, 0), alu64K(ALUAdd, R0, 1), jmpK(JumpLT, R0, 1_500_000, -2), exit())
	_, err = run(t, count, nil)
	if !errors.Is(err, bpf.ErrInstructionLimit) {
		t.Fatalf("default limit: %v", err)
	}
	if got, err := run(t, count, nil, WithInstructionLimit(0)); err != nil || got != 1_500_000 {
		t.Fatalf("unlimited: %d, %v", got, err)
	}
}

func TestNewRejects(t *testing.T) {
	bad := func(op Opcode, dst, src Register, off int16, imm int32) Instruction {
		return Instruction{Op: op, Dst: dst, Src: src, Off: off, Imm: imm}
	}
	cases := []struct {
		name string
		prog []Instruction
		err  error
		pc   int // -1: no pc check
	}{
		{"empty", nil, bpf.ErrInvalidProgram, -1},
		{"unknown alu op", prog(bad(0xf7, 0, 0, 0, 0), exit()), bpf.ErrInvalidInstruction, 0},
		{"unknown jump op", prog(bad(0xf5, 0, 0, 0, 0), exit()), bpf.ErrInvalidInstruction, 0},
		{"jmp32 exit", prog(bad(0x96, 0, 0, 0, 0), exit()), bpf.ErrInvalidInstruction, 0},
		{"jmp32 call", prog(bad(0x86, 0, 0, 0, 0), exit()), bpf.ErrInvalidInstruction, 0},
		{"ja with src bit", prog(bad(0x0d, 0, 0, 0, 0), exit()), bpf.ErrInvalidInstruction, 0},
		{"unknown LD mode", prog(bad(0x00, 0, 0, 0, 0), exit()), bpf.ErrInvalidInstruction, 0},
		{"abs dw", prog(bad(0x38, 0, 0, 0, 0), exit()), bpf.ErrInvalidInstruction, 0},
		{"LDX imm mode", prog(bad(0x19, 0, 0, 0, 0), exit()), bpf.ErrInvalidInstruction, 0},
		{"LDX memsx dw", prog(bad(0x99, 0, 1, 0, 0), exit()), bpf.ErrInvalidInstruction, 0},
		{"ST atomic mode", prog(bad(0xc2, 0, 0, 0, 0), exit()), bpf.ErrInvalidInstruction, 0},
		{"STX abs mode", prog(bad(0x23, 0, 0, 0, 0), exit()), bpf.ErrInvalidInstruction, 0},
		{"dst out of range", prog(movK(11, 0), exit()), bpf.ErrInvalidInstruction, 0},
		{"src out of range", prog(movX(R0, 11), exit()), bpf.ErrInvalidInstruction, 0},
		{"pc is a slot index", prog(ld64(R0, 1), movK(11, 0), exit()), bpf.ErrInvalidInstruction, 2},
		{"write r10 alu", prog(movK(R10, 0), exit()), bpf.ErrInvalidInstruction, 0},
		{"write r10 alu32", prog(alu32K(ALUAdd, R10, 1), exit()), bpf.ErrInvalidInstruction, 0},
		{"write r10 ldx", prog(ldx(SizeB, R10, R1, 0), exit()), bpf.ErrInvalidInstruction, 0},
		{"write r10 ld64", prog(ld64(R10, 1), exit()), bpf.ErrInvalidInstruction, 0},
		{"write r10 fetch", prog(atomicOp(SizeDW, AtomicAdd|AtomicFetch, R1, R10, 0), exit()), bpf.ErrInvalidInstruction, 0},
		{"ld64 pseudo map", prog(Instruction{Op: OpLdImm64, Dst: R1, Src: PseudoMapFD, Imm64: 3}, exit()), bpf.ErrInvalidInstruction, 0},
		{"bad end width", prog(endian(ClassALU, SourceX, R0, 24), exit()), bpf.ErrInvalidInstruction, 0},
		{"bswap with X", prog(endian(ClassALU64, SourceX, R0, 16), exit()), bpf.ErrInvalidInstruction, 0},
		{"movsx k", prog(withOff(alu64K(ALUMov, R0, 1), 8), exit()), bpf.ErrInvalidInstruction, 0},
		{"movsx32 in alu32", prog(withOff(alu32X(ALUMov, R0, R1), 32), exit()), bpf.ErrInvalidInstruction, 0},
		{"mov bad off", prog(withOff(alu64X(ALUMov, R0, R1), 7), exit()), bpf.ErrInvalidInstruction, 0},
		{"div bad off", prog(withOff(alu64X(ALUDiv, R0, R1), 2), exit()), bpf.ErrInvalidInstruction, 0},
		{"add with off", prog(withOff(alu64X(ALUAdd, R0, R1), 1), exit()), bpf.ErrInvalidInstruction, 0},
		{"neg X", prog(alu64X(ALUNeg, R0, R1), exit()), bpf.ErrInvalidInstruction, 0},
		{"atomic bad op", prog(atomicOp(SizeDW, 0x77, R1, R2, 0), exit()), bpf.ErrInvalidInstruction, 0},
		{"atomic byte", prog(atomicOp(SizeB, AtomicAdd, R1, R2, 0), exit()), bpf.ErrInvalidInstruction, 0},
		{"atomic half", prog(atomicOp(SizeH, AtomicAdd, R1, R2, 0), exit()), bpf.ErrInvalidInstruction, 0},
		{"jump out of range fwd", prog(ja(5), exit()), bpf.ErrInvalidProgram, 0},
		{"jump out of range back", prog(movK(R0, 0), ja(-3), exit()), bpf.ErrInvalidProgram, 1},
		{"cond jump out of range", prog(jmpK(JumpEQ, R0, 0, 2), exit()), bpf.ErrInvalidProgram, 0},
		{"gotol out of range", prog(gotol(-5), exit()), bpf.ErrInvalidProgram, 0},
		{"call out of range", prog(call(9), exit()), bpf.ErrInvalidProgram, 0},
		{"jump into ld64", prog(ja(1), ld64(R0, 1), exit()), bpf.ErrInvalidProgram, 0},
		{"jump into ld64 back", prog(ld64(R0, 1), jmpK(JumpEQ, R0, 0, -2), exit()), bpf.ErrInvalidProgram, 2},
		{"missing exit", prog(movK(R0, 1)), bpf.ErrInvalidProgram, 0},
		{"ends in cond jump", prog(movK(R0, 1), jmpK(JumpEQ, R0, 0, -1)), bpf.ErrInvalidProgram, 1},
		{"ends in ld64", prog(ld64(R0, 1)), bpf.ErrInvalidProgram, 0},
		{"helper call", prog(Instruction{Op: OpCall, Src: CallHelper, Imm: 999}, exit()), bpf.ErrUnknownHelper, 0},
		{"kfunc call", prog(Instruction{Op: OpCall, Src: CallKfunc, Imm: 1}, exit()), bpf.ErrInvalidInstruction, 0},
		{"unknown call kind", prog(Instruction{Op: OpCall, Src: 3, Imm: 1}, exit()), bpf.ErrInvalidInstruction, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := New(c.prog)
			if err == nil {
				t.Fatal("expected an error")
			}
			if !errors.Is(err, c.err) {
				t.Fatalf("err = %v, want %v", err, c.err)
			}
			if c.pc >= 0 {
				wantErrAt(t, err, c.err, c.pc)
			}
		})
	}
}

func TestNewAccepts(t *testing.T) {
	for name, p := range map[string][]Instruction{
		"exit":              prog(exit()),
		"ja at end":         prog(ja(-1)),
		"gotol":             prog(gotol(-1)),
		"call":              prog(call(1), exit(), exit()),
		"atomic fetch":      prog(atomicOp(SizeDW, AtomicXchg, R1, R2, 0), exit()),
		"cmpxchg r0":        prog(atomicOp(SizeW, AtomicCmpXchg, R10, R0, -4), exit()),
		"store to r10 base": prog(st(SizeB, R10, -1, 1), exit()),
	} {
		if _, err := New(p); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestConcurrentRuns(t *testing.T) {
	// r0 = mem[0] + stack round trip; every goroutine uses its own memory.
	vm, err := New(prog(
		ldx(SizeB, R2, R1, 0),
		stx(SizeDW, R10, R2, -8),
		call(3), // -> 7
		ldx(SizeDW, R3, R10, -8),
		movX(R0, R3),
		alu64X(ALUAdd, R0, R2),
		exit(),
		st(SizeDW, R10, -8, 0x7777),
		exit(),
	))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				mem := []byte{byte(g + i)}
				got, err := vm.Run(mem)
				if want := 2 * uint64(byte(g+i)); err != nil || got != want {
					t.Errorf("got %d, %v; want %d", got, err, want)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestZeroAllocs(t *testing.T) {
	vm, err := New(loopProgram(100))
	if err != nil {
		t.Fatal(err)
	}
	mem := make([]byte, 64)
	if _, err := vm.Run(mem); err != nil { // warm the pool
		t.Fatal(err)
	}
	allocs := testing.AllocsPerRun(100, func() {
		if _, err := vm.Run(mem); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Fatalf("allocs per run = %v, want 0", allocs)
	}
}

func loopProgram(n int32) []Instruction {
	return prog(
		movK(R0, 0),
		ldx(SizeB, R3, R1, 0),
		alu64K(ALUAdd, R0, 1),
		alu64X(ALUXor, R3, R0),
		stx(SizeDW, R10, R3, -8),
		jmpK(JumpLT, R0, n, -4),
		exit(),
	)
}

func BenchmarkRun(b *testing.B) {
	vm, err := New(loopProgram(1000))
	if err != nil {
		b.Fatal(err)
	}
	mem := make([]byte, 64)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := vm.Run(mem); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(5*1000+2)*float64(b.N)/b.Elapsed().Seconds()/1e6, "Minsn/s")
}

func FuzzRun(f *testing.F) {
	seed := func(p []Instruction) {
		if b, err := Encode(p, binary.LittleEndian); err == nil {
			f.Add(b)
		}
	}
	seed(loopProgram(5))
	seed(recursion(3))
	seed(prog(ld64(R1, 1<<32), ldx(SizeDW, R0, R1, 0), exit()))
	seed(prog(movK(R2, 1), atomicOp(SizeDW, AtomicCmpXchg, R1, R2, 0), exit()))
	seed(prog(ldAbs(SizeW, 0), ldInd(SizeH, R1, 2), exit()))
	seed(prog(movK(R1, 5), withOff(alu64X(ALUDiv, R0, R1), 1), withOff(alu32X(ALUMod, R0, R1), 1), exit()))
	seed(incr(0))
	seed(prog(incr(0), movK(R0, 1), exit()))
	seed(tailProg(0))
	seed(prog(ldMapValue(R1, 0, 8), ldx(SizeDW, R0, R1, 0), exit()))
	seed(prog(
		st(SizeW, R10, -4, 1), st(SizeW, R10, -8, 2), ldMap(R1, 1),
		movX(R2, R10), alu64K(ALUAdd, R2, -4), movX(R3, R10), alu64K(ALUAdd, R3, -8), movK(R4, 0),
		callH(HelperMapUpdateElem), callH(HelperMapDeleteElem), callH(HelperGetPrandomU32), exit()))
	seed(append(putStr(-16, "x=%d %s"), movX(R1, R10), alu64K(ALUAdd, R1, -16), movK(R2, 8), movX(R3, R10), callH(HelperTracePrintk), exit()))
	seed(prog(alu64K(ALUAdd, R1, 4), movK(R2, -1), callH(fuzzProbeHelper), exit()))
	f.Fuzz(func(t *testing.T, data []byte) {
		insns, err := Decode(data, binary.LittleEndian)
		if err != nil {
			return
		}
		arr := maps.NewArray(16, 2)
		hash := maps.NewHash(4, 8, 4)
		pa := maps.NewProgArray(2)
		opts := []Option{WithInstructionLimit(2000), WithMaps(pa, arr, hash), WithHelpers(fuzzHelpers())}
		vm, err := New(insns, opts...)
		if err != nil {
			return
		}
		if err := pa.Set(0, vm); err != nil {
			t.Fatal(err)
		}
		mem := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
		// Fuzzing only looks for panics, so run results are ignored.
		_, _ = vm.Run(mem)
		_, _ = vm.RunContext(mem[:4], mem[4:])
		_, _ = vm.Run(nil)
		// The same program without maps or helpers must also be safe.
		if vm, err := New(insns, WithInstructionLimit(2000)); err == nil {
			_, _ = vm.Run(mem)
		}
	})
}

// fuzzProbeHelper is the ID of a helper that, like a user-written one, hands
// guest-controlled pointers and lengths to the Call accessors.
const fuzzProbeHelper = 100

func fuzzHelpers() *HelperSet {
	h := DefaultHelpers()
	h.Register(fuzzProbeHelper, func(c *Call) (uint64, error) {
		if b, err := c.Bytes(c.R1, c.R2); err == nil && uint64(len(b)) != c.R2 {
			panic("Bytes returned a slice of the wrong length")
		}
		if b, err := c.WritableBytes(c.R3, c.R4); err == nil {
			clear(b)
		}
		// Only panics matter here, so the results are ignored.
		_, _ = c.CString(c.R1, c.R2)
		_, _ = c.Map(c.R5)
		return c.R2, nil
	})
	return h
}
