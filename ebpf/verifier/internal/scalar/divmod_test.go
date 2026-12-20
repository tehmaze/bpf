package scalar

import (
	"math"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
)

// signedRange is the scalar whose signed 64-bit range is [lo, hi].
func signedRange(lo, hi int64) Scalar {
	s := Unknown()
	s.SMin, s.SMax = lo, hi
	return settle(s)
}

// sconst is the scalar of the signed constant v.
func sconst(v int64) Scalar { return Const(uint64(v)) }

// signedRange32 is the 32-bit scalar whose signed range is [lo, hi].
func signedRange32(lo, hi int32) Scalar {
	s := Unknown()
	s.S32Min, s.S32Max = lo, hi
	return zext32(settle(s))
}

func TestALUSignedDivMod(t *testing.T) {
	tests := []struct {
		name     string
		op       ebpf.ALUOp
		dst, src Scalar
		is64     bool
		lo, hi   int64 // the signed range of the result, at the width of the operation
	}{
		{"div by positive", ebpf.ALUDiv, signedRange(-8, 10), sconst(3), true, -2, 3},
		{"div by negative", ebpf.ALUDiv, signedRange(-8, 10), sconst(-3), true, -3, 2},
		{"div negative dividend", ebpf.ALUDiv, signedRange(-9, -1), sconst(3), true, -3, 0},
		{"div by range", ebpf.ALUDiv, signedRange(-100, 100), signedRange(2, 4), true, -50, 50},
		{"div by range with zero", ebpf.ALUDiv, signedRange(10, 20), signedRange(-1, 1), true, -20, 20},
		{"mod positive dividend", ebpf.ALUMod, signedRange(0, 100), sconst(7), true, 0, 6},
		{"mod negative dividend", ebpf.ALUMod, signedRange(-100, -1), sconst(7), true, -6, 0},
		{"mod small dividend", ebpf.ALUMod, signedRange(-8, 10), sconst(11), true, -8, 10},
		{"mod negative divisor", ebpf.ALUMod, signedRange(-100, 100), sconst(-7), true, -6, 6},
		{"mod by minus one", ebpf.ALUMod, signedRange(-100, 100), sconst(-1), true, 0, 0},
		{"mod by zero keeps dividend", ebpf.ALUMod, signedRange(-8, 10), sconst(0), true, -8, 10},
		{"div by zero is zero", ebpf.ALUDiv, signedRange(-8, 10), sconst(0), true, 0, 0},
		{"div32", ebpf.ALUDiv, signedRange32(-8, 10), sconst(3), false, -2, 3},
		{"mod32", ebpf.ALUMod, signedRange32(-8, 10), sconst(3), false, -2, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := ALUSigned(tt.op, tt.dst, tt.src, tt.is64)
			if tt.is64 {
				if r.SMin != tt.lo || r.SMax != tt.hi {
					t.Errorf("signed range = [%d, %d], want [%d, %d] (%v)", r.SMin, r.SMax, tt.lo, tt.hi, r)
				}
				return
			}
			if int64(r.S32Min) != tt.lo || int64(r.S32Max) != tt.hi {
				t.Errorf("signed32 range = [%d, %d], want [%d, %d] (%v)", r.S32Min, r.S32Max, tt.lo, tt.hi, r)
			}
			if r.UMax > math.MaxUint32 {
				t.Errorf("32-bit result is not zero-extended: %v", r)
			}
		})
	}
}

func TestALUSignedDivOverflow(t *testing.T) {
	// MIN / -1 wraps to MIN, so a dividend range that holds MIN has no
	// useful quotient range.
	r := ALUSigned(ebpf.ALUDiv, signedRange(math.MinInt64, math.MinInt64+10), sconst(-1), true)
	if !r.Contains(uint64(1) << 63) {
		t.Errorf("MIN / -1 = %v lacks MIN", r)
	}
	r32 := ALUSigned(ebpf.ALUDiv, signedRange32(math.MinInt32, math.MinInt32+10), sconst(-1), false)
	if !r32.Contains(0x80000000) {
		t.Errorf("S32_MIN / -1 = %v lacks S32_MIN", r32)
	}
}
