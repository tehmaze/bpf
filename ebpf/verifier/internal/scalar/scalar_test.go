package scalar

import (
	"math"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
)

func TestConstFolding(t *testing.T) {
	vals := []uint64{0, 1, 2, 7, 0x7f, 0x80, 0xff, 0x7fffffff, 0x80000000, 0xffffffff, 1 << 32, math.MaxInt64, 1 << 63, math.MaxUint64, 0x123456789abcdef0}
	for _, op := range aluOps {
		for _, is64 := range []bool{true, false} {
			for _, signed := range []bool{false, true} {
				if signed && op != ebpf.ALUDiv && op != ebpf.ALUMod {
					continue
				}
				for _, a := range vals {
					for _, b := range vals {
						if (op == ebpf.ALULsh || op == ebpf.ALURsh || op == ebpf.ALUArsh) && b >= width(is64) {
							// Oversized shifts are not modelled: see TestOversizedShift.
							continue
						}
						var off int16
						var got Scalar
						if signed {
							off = 1
							got = ALUSigned(op, Const(a), Const(b), is64)
						} else {
							got = ALU(op, Const(a), Const(b), is64)
						}
						var want uint64
						if op == ebpf.ALUNeg {
							want = concreteNeg(t, a, is64)
						} else {
							want = concreteALU(t, op, off, a, b, is64)
						}
						if v, ok := got.IsConst(); !ok || v != want {
							t.Fatalf("op %#x signed=%v is64=%v %#x, %#x: got %v, want %#x", op, signed, is64, a, b, got, want)
						}
					}
				}
			}
		}
	}
}

func TestConstExt(t *testing.T) {
	for _, v := range []uint64{0, 0x80, 0x8000, 0x80000000, 0x1122334455667788, math.MaxUint64} {
		for _, n := range []int{8, 16, 32} {
			for _, is64 := range []bool{true, false} {
				if !is64 && n == 32 {
					continue
				}
				class := ebpf.ClassALU
				if is64 {
					class = ebpf.ClassALU64
				}
				want := run(t, []ebpf.Instruction{
					ld(ebpf.R0, 0), ld(ebpf.R1, v),
					{Op: ebpf.Opcode(class) | ebpf.Opcode(ebpf.ALUMov) | ebpf.Opcode(ebpf.SourceX), Dst: ebpf.R0, Src: ebpf.R1, Off: int16(n)},
					exit(),
				}, nil)
				if got, ok := Movsx(Const(v), n, is64).IsConst(); !ok || got != want {
					t.Errorf("Movsx(%#x, %d, %v) = %#x, %v; want %#x", v, n, is64, got, ok, want)
				}
			}
		}
		for _, n := range []int{16, 32, 64} {
			for form, op := range []ebpf.Opcode{ebpf.OpLe, ebpf.OpBe, ebpf.OpBswap} {
				want := run(t, []ebpf.Instruction{ld(ebpf.R0, v), {Op: op, Dst: ebpf.R0, Imm: int32(n)}, exit()}, nil)
				got, ok := End(Const(v), n, form == 1, form == 2).IsConst()
				if !ok || got != want {
					t.Errorf("End(%#x, %d, form %d) = %#x, %v; want %#x", v, n, form, got, ok, want)
				}
			}
		}
	}
}

// and returns r &= mask, as the instruction "r &= imm".
func and(s Scalar, m uint64) Scalar { return ALU(ebpf.ALUAnd, s, Const(m), true) }

func TestPrecision(t *testing.T) {
	t.Run("and mask", func(t *testing.T) {
		r := and(Unknown(), 0xff)
		if r.UMax != 255 || r.UMin != 0 || r.SMax != 255 || r.SMin != 0 || r.Var != (Tnum{Mask: 0xff}) {
			t.Errorf("got %+v", r)
		}
	})
	t.Run("shift after and", func(t *testing.T) {
		r := ALU(ebpf.ALULsh, and(Unknown(), 0xff), Const(2), true)
		if r.UMax != 1020 || r.Var != (Tnum{Mask: 0x3fc}) {
			t.Errorf("got %+v", r)
		}
	})
	t.Run("bounded add", func(t *testing.T) {
		x := and(Unknown(), 0xff)
		r := ALU(ebpf.ALUAdd, x, x, true)
		if r.UMin != 0 || r.UMax != 510 || r.SMax != 510 {
			t.Errorf("got %+v", r)
		}
		y := ALU(ebpf.ALUAdd, x, Const(16), true)
		if y.UMin != 16 || y.UMax != 271 {
			t.Errorf("got %+v", y)
		}
	})
	t.Run("sub keeps bounds", func(t *testing.T) {
		x := Const(100).Join(Const(200))
		r := ALU(ebpf.ALUSub, x, Const(10), true)
		if r.UMin != 90 || r.UMax != 190 {
			t.Errorf("got %+v", r)
		}
	})
	t.Run("mul bounded", func(t *testing.T) {
		x := and(Unknown(), 0xff)
		r := ALU(ebpf.ALUMul, x, Const(4), true)
		if r.UMax != 1020 {
			t.Errorf("got %+v", r)
		}
	})
	t.Run("branch gt", func(t *testing.T) {
		_, _, fa, _, taken, fall := Branch(ebpf.JumpGT, Unknown(), Const(10), false)
		if !taken || !fall || fa.UMax != 10 || fa.UMin != 0 {
			t.Errorf("fall-through: taken=%v fall=%v %+v", taken, fall, fa)
		}
	})
	t.Run("branch gt taken", func(t *testing.T) {
		ta, _, _, _, _, _ := Branch(ebpf.JumpGT, Unknown(), Const(10), false)
		if ta.UMin != 11 {
			t.Errorf("got %+v", ta)
		}
	})
	t.Run("branch eq const", func(t *testing.T) {
		ta, _, fa, _, taken, fall := Branch(ebpf.JumpEQ, Unknown(), Const(42), false)
		if v, ok := ta.IsConst(); !ok || v != 42 || !taken || !fall {
			t.Errorf("got %+v", ta)
		}
		if fa != Unknown() {
			t.Errorf("fall-through of an unknown excludes nothing: %+v", fa)
		}
	})
	t.Run("branch decided", func(t *testing.T) {
		x := and(Unknown(), 0xf)
		_, _, _, _, taken, fall := Branch(ebpf.JumpGT, x, Const(100), false)
		if taken || !fall {
			t.Errorf("taken=%v fall=%v", taken, fall)
		}
		_, _, _, _, taken, fall = Branch(ebpf.JumpEQ, Const(1), Const(1), true)
		if !taken || fall {
			t.Errorf("taken=%v fall=%v", taken, fall)
		}
	})
	t.Run("branch ne edge", func(t *testing.T) {
		x := and(Unknown(), 0xf)
		ta, _, _, _, _, _ := Branch(ebpf.JumpNE, x, Const(0), false)
		if ta.UMin != 1 {
			t.Errorf("got %+v", ta)
		}
	})
	t.Run("branch signed", func(t *testing.T) {
		ta, _, fa, _, _, _ := Branch(ebpf.JumpSLT, Unknown(), Const(0), false)
		if ta.SMax != -1 || fa.SMin != 0 || fa.UMax != math.MaxInt64 {
			t.Errorf("ta=%+v fa=%+v", ta, fa)
		}
	})
	t.Run("branch jmp32 refines the low half only", func(t *testing.T) {
		ta, _, fa, _, _, _ := Branch(ebpf.JumpGT, Unknown(), Const(10), true)
		if ta.U32Min != 11 || ta.UMin != 0 || ta.Var.Mask>>32 != 0xffffffff {
			t.Errorf("ta=%+v", ta)
		}
		if fa.U32Max != 10 || fa.UMin != 0 || fa.Var.Mask>>32 != 0xffffffff {
			t.Errorf("fa=%+v", fa)
		}
	})
	t.Run("alu32 keeps the upper half zero", func(t *testing.T) {
		r := ALU(ebpf.ALUAdd, Unknown(), Const(1), false)
		if r.UMax != math.MaxUint32 || r.Var.Mask != math.MaxUint32 || r.SMin != 0 {
			t.Errorf("got %+v", r)
		}
		r = ALU(ebpf.ALUMov, Unknown(), Unknown(), false)
		if r.UMax != math.MaxUint32 {
			t.Errorf("got %+v", r)
		}
	})
	t.Run("set", func(t *testing.T) {
		ta, _, fa, _, _, _ := Branch(ebpf.JumpSET, Unknown(), Const(4), false)
		if ta.Var.Value != 4 || fa.Var.Mask != ^uint64(4) {
			t.Errorf("ta=%v fa=%v", ta, fa)
		}
	})
	t.Run("mod power of two", func(t *testing.T) {
		r := ALU(ebpf.ALUMod, Unknown(), Const(8), true)
		if r.UMax != 7 {
			t.Errorf("got %+v", r)
		}
	})
	t.Run("rsh", func(t *testing.T) {
		r := ALU(ebpf.ALURsh, Unknown(), Const(60), true)
		if r.UMax != 15 {
			t.Errorf("got %+v", r)
		}
	})
	t.Run("arsh keeps sign", func(t *testing.T) {
		r := ALU(ebpf.ALUArsh, Unknown(), Const(56), true)
		if r.SMin != -128 || r.SMax != 127 {
			t.Errorf("got %+v", r)
		}
	})
	t.Run("loads", func(t *testing.T) {
		if r := ZeroExt(2); r.UMax != 0xffff || r.Var.Mask != 0xffff {
			t.Errorf("got %+v", r)
		}
		if r := SignExt(1); r.SMin != -128 || r.SMax != 127 {
			t.Errorf("got %+v", r)
		}
	})
	t.Run("movsx", func(t *testing.T) {
		r := Movsx(and(Unknown(), 0x7f), 8, true)
		if r.UMax != 0x7f {
			t.Errorf("got %+v", r)
		}
	})
}

func TestWithinJoin(t *testing.T) {
	small := and(Unknown(), 0xff)
	if !small.Within(Unknown()) || Unknown().Within(small) {
		t.Error("Within")
	}
	if !Const(5).Within(small) || Const(300).Within(small) {
		t.Error("Within const")
	}
	j := Const(1).Join(Const(3))
	if j.UMin != 1 || j.UMax != 3 || !j.Contains(3) || !Const(1).Within(j) || !Const(3).Within(j) {
		t.Errorf("Join: %+v", j)
	}
}

func TestString(t *testing.T) {
	for _, c := range []struct {
		s    Scalar
		want string
	}{
		{Unknown(), "scalar()"},
		{Const(42), "42"},
		{Const(math.MaxUint64), "-1"},
		{Const(0x123456789), "0x123456789"},
		{and(Unknown(), 0xff), "scalar(umax=255,var_off=(0x0; 0xff))"},
		{ALU(ebpf.ALULsh, and(Unknown(), 0xff), Const(2), true), "scalar(umax=1020,var_off=(0x0; 0x3fc))"},
	} {
		if got := c.s.String(); got != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}
}

func TestTnum(t *testing.T) {
	a, b := Tnum{Value: 0x10, Mask: 0x3}, Tnum{Value: 0x4, Mask: 0x1}
	if r := a.Add(b); !r.Contains(0x10+0x4) || !r.Contains(0x13+0x5) || r.Value&r.Mask != 0 {
		t.Errorf("Add: %v", r)
	}
	if r := a.Mul(b); !r.Contains(0x10*0x4) || !r.Contains(0x13*0x5) {
		t.Errorf("Mul: %v", r)
	}
	if r := Range(0x10, 0x1f); r != (Tnum{Value: 0x10, Mask: 0xf}) {
		t.Errorf("Range: %v", r)
	}
	if !TnumConst(5).In(Tnum{Mask: 7}) || TnumConst(8).In(Tnum{Mask: 7}) {
		t.Error("In")
	}
	if u := TnumConst(1).Union(TnumConst(2)); u != (Tnum{Mask: 3}) {
		t.Errorf("Union: %v", u)
	}
	if i := (Tnum{Mask: 0xff}).Intersect(Tnum{Value: 0x10, Mask: 0xf0}); i != (Tnum{Value: 0, Mask: 0xf0 & 0xff}) && !i.Contains(0x10) {
		t.Errorf("Intersect: %v", i)
	}
	if r := (Tnum{Value: 0x80, Mask: 0}).Arsh(3, 32); r.Value != 0x10 {
		t.Errorf("Arsh: %v", r)
	}
	if r := (Tnum{Value: 1 << 31}).Arsh(4, 32); r.Value != 0xf8000000 {
		t.Errorf("Arsh32: %v", r)
	}
	if r := TnumConst(5).Neg(); r.Value != math.MaxUint64-4 {
		t.Errorf("Neg: %v", r)
	}
	if r := TnumUnknown().ClearSubreg(); r.Mask != 0xffffffff00000000 {
		t.Errorf("ClearSubreg: %v", r)
	}
}

func width(is64 bool) uint64 {
	if is64 {
		return 64
	}
	return 32
}

func TestOversizedShift(t *testing.T) {
	for _, op := range []ebpf.ALUOp{ebpf.ALULsh, ebpf.ALURsh, ebpf.ALUArsh} {
		got := ALU(op, Const(1), Const(32), false)
		if _, ok := got.IsConst(); ok || got.UMax != math.MaxUint32 {
			t.Errorf("op %#x 32-bit by 32: %v, want unknown 32-bit", op, got)
		}
		got = ALU(op, Const(1), Const(64), true)
		if _, ok := got.IsConst(); ok || got.UMax != math.MaxUint64 {
			t.Errorf("op %#x 64-bit by 64: %v, want unknown", op, got)
		}
	}
}

// TestLshBy32 checks that a shift left by 32 takes its signed bounds from
// the 32-bit bounds of the operand when those are not negative.
func TestLshBy32(t *testing.T) {
	a := Unknown()
	a.S32Min, a.S32Max = 0, 24
	r := ALU(ebpf.ALULsh, a, Const(32), true)
	if r.SMin != 0 || r.SMax != 24<<32 {
		t.Errorf("[0, 24] << 32: smin=%d smax=%d, want 0 and %d", r.SMin, r.SMax, int64(24)<<32)
	}
	a.S32Min = -5
	r = ALU(ebpf.ALULsh, a, Const(32), true)
	if r.SMin != math.MinInt64 || r.SMax != 24<<32 {
		t.Errorf("[-5, 24] << 32: smin=%d smax=%d, want %d and %d", r.SMin, r.SMax, int64(math.MinInt64), int64(24)<<32)
	}
}
