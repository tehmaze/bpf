package scalar

import (
	"math"

	"github.com/tehmaze/bpf/ebpf"
)

// Scalar is a set of 64-bit values: those contained in Var and in every
// one of the four ranges. The 32-bit ranges bound the low 32 bits.
type Scalar struct {
	// Var holds the known bits.
	Var Tnum

	// SMin and SMax bound the value as a signed 64-bit number.
	SMin int64
	SMax int64

	// UMin and UMax bound the value as an unsigned 64-bit number.
	UMin uint64
	UMax uint64

	// S32Min and S32Max bound the low 32 bits as a signed number.
	S32Min int32
	S32Max int32

	// U32Min and U32Max bound the low 32 bits as an unsigned number.
	U32Min uint32
	U32Max uint32
}

// Const returns the scalar of exactly v.
func Const(v uint64) Scalar {
	return Scalar{
		Var:  TnumConst(v),
		SMin: int64(v), SMax: int64(v),
		UMin: v, UMax: v,
		S32Min: int32(v), S32Max: int32(v),
		U32Min: uint32(v), U32Max: uint32(v),
	}
}

// Unknown returns the scalar of every value.
func Unknown() Scalar {
	return Scalar{
		Var:  TnumUnknown(),
		SMin: math.MinInt64, SMax: math.MaxInt64,
		UMin: 0, UMax: math.MaxUint64,
		S32Min: math.MinInt32, S32Max: math.MaxInt32,
		U32Min: 0, U32Max: math.MaxUint32,
	}
}

// Contains reports whether v is one of the values of s.
func (s Scalar) Contains(v uint64) bool {
	lo := uint32(v)
	return s.Var.Contains(v) &&
		int64(v) >= s.SMin && int64(v) <= s.SMax &&
		v >= s.UMin && v <= s.UMax &&
		int32(lo) >= s.S32Min && int32(lo) <= s.S32Max &&
		lo >= s.U32Min && lo <= s.U32Max
}

// ALU returns the result of dst = dst op src. is64 selects ALU64; a 32-bit
// operation zero-extends its result. Stub: the result is Unknown.
func ALU(op ebpf.ALUOp, dst, src Scalar, is64 bool) Scalar {
	_, _, _, _ = op, dst, src, is64
	return Unknown()
}
