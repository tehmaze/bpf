package scalar

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf"
)

var aluOps = []ebpf.ALUOp{
	ebpf.ALUAdd, ebpf.ALUSub, ebpf.ALUMul, ebpf.ALUDiv, ebpf.ALUMod,
	ebpf.ALUOr, ebpf.ALUAnd, ebpf.ALUXor, ebpf.ALULsh, ebpf.ALURsh,
	ebpf.ALUArsh, ebpf.ALUMov, ebpf.ALUNeg,
}

var jumpOps = []ebpf.JumpOp{
	ebpf.JumpEQ, ebpf.JumpNE, ebpf.JumpGT, ebpf.JumpGE, ebpf.JumpLT, ebpf.JumpLE,
	ebpf.JumpSGT, ebpf.JumpSGE, ebpf.JumpSLT, ebpf.JumpSLE, ebpf.JumpSET,
}

func FuzzALU(f *testing.F) {
	f.Add(uint8(0), uint8(0), uint8(0), true, uint64(1), uint64(2), uint64(0xff), uint64(3), uint64(4), uint64(1), uint8(0), uint8(0))
	f.Add(uint8(2), uint8(8), uint8(7), false, uint64(0xff), uint64(0), uint64(0xff), uint64(2), uint64(2), uint64(0), uint8(0), uint8(0))
	f.Fuzz(func(t *testing.T, op, ka, kb uint8, is64 bool, a1, a2, am, b1, b2, bm uint64, ia, ib uint8) {
		o := aluOps[int(op)%len(aluOps)]
		signed := op&0x80 != 0 && (o == ebpf.ALUDiv || o == ebpf.ALUMod)
		sa, ma := gen(ka, a1, a2, am)
		sb, mb := gen(kb, b1, b2, bm)
		a, b := pick(t, ma, ia), pick(t, mb, ib)
		checkValid(t, "dst", sa)
		checkValid(t, "src", sb)
		var r Scalar
		var off int16
		if signed {
			r = ALUSigned(o, sa, sb, is64)
			off = 1
		} else {
			r = ALU(o, sa, sb, is64)
		}
		checkValid(t, "result", r)
		var got uint64
		if o == ebpf.ALUNeg {
			got = concreteNeg(t, a, is64)
		} else {
			got = concreteALU(t, o, off, a, b, is64)
		}
		if !r.Contains(got) {
			t.Fatalf("%v signed=%v is64=%v: %v (%+v) op %v (%+v) = %#x, with %#x op %#x; result %v (%+v) lacks it",
				o, signed, is64, sa, sa, sb, sb, got, a, b, r, r)
		}
		if is64 {
			return
		}
		if r.UMax > 0xffffffff {
			t.Fatalf("32-bit result not zero-extended: %+v", r)
		}
	})
}

func concreteNeg(t testing.TB, a uint64, is64 bool) uint64 {
	class := ebpf.ClassALU
	if is64 {
		class = ebpf.ClassALU64
	}
	return run(t, []ebpf.Instruction{
		ld(ebpf.R0, a),
		{Op: ebpf.Opcode(class) | ebpf.Opcode(ebpf.ALUNeg), Dst: ebpf.R0},
		exit(),
	}, nil)
}

func FuzzBranch(f *testing.F) {
	f.Add(uint8(0), uint8(0), uint8(0), false, uint64(1), uint64(2), uint64(0xff), uint64(3), uint64(4), uint64(1), uint8(0), uint8(0))
	f.Add(uint8(3), uint8(7), uint8(0), true, uint64(1), uint64(2), uint64(0xff), uint64(3), uint64(4), uint64(1), uint8(1), uint8(0))
	f.Fuzz(func(t *testing.T, op, ka, kb uint8, is32 bool, a1, a2, am, b1, b2, bm uint64, ia, ib uint8) {
		o := jumpOps[int(op)%len(jumpOps)]
		sa, ma := gen(ka, a1, a2, am)
		sb, mb := gen(kb, b1, b2, bm)
		a, b := pick(t, ma, ia), pick(t, mb, ib)
		ta, tb, fa, fb, taken, fall := Branch(o, sa, sb, is32)
		for name, s := range map[string]Scalar{"ta": ta, "tb": tb, "fa": fa, "fb": fb} {
			checkValid(t, name, s)
		}
		if !taken && !fall {
			t.Fatalf("neither path feasible for %v %v %v", sa, o, sb)
		}
		if concreteBranch(t, o, a, b, is32) {
			if !taken || !ta.Contains(a) || !tb.Contains(b) {
				t.Fatalf("%v: %+v %v %+v taken with %#x, %#x: taken=%v ta=%+v tb=%+v", o, sa, is32, sb, a, b, taken, ta, tb)
			}
		} else if !fall || !fa.Contains(a) || !fb.Contains(b) {
			t.Fatalf("%v: %+v %v %+v falls with %#x, %#x: fall=%v fa=%+v fb=%+v", o, sa, is32, sb, a, b, fall, fa, fb)
		}
	})
}

func FuzzMovsx(f *testing.F) {
	f.Add(uint8(0), uint8(0), true, uint64(0x80), uint64(0x7f), uint64(0xff), uint8(0))
	f.Fuzz(func(t *testing.T, k, w uint8, is64 bool, v1, v2, m uint64, i uint8) {
		nbits := [...]int{8, 16, 32}[int(w)%3]
		if !is64 && nbits == 32 {
			nbits = 16
		}
		s, mem := gen(k, v1, v2, m)
		v := pick(t, mem, i)
		r := Movsx(s, nbits, is64)
		checkValid(t, "result", r)
		class := ebpf.ClassALU
		if is64 {
			class = ebpf.ClassALU64
		}
		got := run(t, []ebpf.Instruction{
			ld(ebpf.R0, 0), ld(ebpf.R1, v),
			{Op: ebpf.Opcode(class) | ebpf.Opcode(ebpf.ALUMov) | ebpf.Opcode(ebpf.SourceX), Dst: ebpf.R0, Src: ebpf.R1, Off: int16(nbits)},
			exit(),
		}, nil)
		if !r.Contains(got) {
			t.Fatalf("movsx%d is64=%v of %+v (%#x) = %#x, result %+v lacks it", nbits, is64, s, v, got, r)
		}
	})
}

func FuzzEnd(f *testing.F) {
	f.Add(uint8(0), uint8(0), uint8(0), uint64(0x1234), uint64(0x5678), uint64(0xff), uint8(0))
	f.Fuzz(func(t *testing.T, k, w, form uint8, v1, v2, m uint64, i uint8) {
		nbits := [...]int{16, 32, 64}[int(w)%3]
		s, mem := gen(k, v1, v2, m)
		v := pick(t, mem, i)
		var op ebpf.Opcode
		var toBE, bswap bool
		switch form % 3 {
		case 0:
			op = ebpf.OpLe
		case 1:
			op, toBE = ebpf.OpBe, true
		default:
			op, bswap = ebpf.OpBswap, true
		}
		r := End(s, nbits, toBE, bswap)
		checkValid(t, "result", r)
		got := run(t, []ebpf.Instruction{
			ld(ebpf.R0, v),
			{Op: op, Dst: ebpf.R0, Imm: int32(nbits)},
			exit(),
		}, nil)
		if !r.Contains(got) {
			t.Fatalf("end%d be=%v swap=%v of %+v (%#x) = %#x, result %+v lacks it", nbits, toBE, bswap, s, v, got, r)
		}
	})
}

func FuzzLoadExt(f *testing.F) {
	f.Add(uint8(0), uint8(0), uint64(0x8080808080808080))
	f.Fuzz(func(t *testing.T, size, signed uint8, word uint64) {
		n := 1 << (size % 4)
		mem := make([]byte, 8)
		for i := range mem {
			mem[i] = byte(word >> (8 * i))
		}
		var ops = map[int][2]ebpf.Opcode{
			1: {ebpf.OpLdxB, ebpf.OpLdxsB},
			2: {ebpf.OpLdxH, ebpf.OpLdxsH},
			4: {ebpf.OpLdxW, ebpf.OpLdxsW},
			8: {ebpf.OpLdxDW, ebpf.OpLdxDW},
		}
		op := ops[n][0]
		r := ZeroExt(n)
		if signed&1 == 1 && n < 8 {
			op, r = ops[n][1], SignExt(n)
		}
		checkValid(t, "result", r)
		got := run(t, []ebpf.Instruction{
			{Op: op, Dst: ebpf.R0, Src: ebpf.R1},
			exit(),
		}, mem)
		if !r.Contains(got) {
			t.Fatalf("load%d signed=%v of %#x = %#x, result %+v lacks it", n, signed&1 == 1, word, got, r)
		}
	})
}

func FuzzMeet(f *testing.F) {
	f.Add(uint8(0), uint8(3), uint64(1), uint64(2), uint64(0xff), uint64(3), uint64(4), uint64(1))
	f.Fuzz(func(t *testing.T, ka, kb uint8, a1, a2, am, b1, b2, bm uint64) {
		sa, ma := gen(ka, a1, a2, am)
		sb, mb := gen(kb, b1, b2, bm)
		r, ok := sa.Meet(sb)
		if ok {
			checkValid(t, "meet", r)
		}
		// A value of both is a value of the meet.
		for _, v := range append(append([]uint64(nil), ma...), mb...) {
			if sa.Contains(v) && sb.Contains(v) && (!ok || !r.Contains(v)) {
				t.Fatalf("%#x is in %+v and %+v, but not in their meet %+v (ok=%v)", v, sa, sb, r, ok)
			}
		}
	})
}
