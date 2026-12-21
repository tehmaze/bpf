package scalar

import (
	"math"
	"strconv"
	"strings"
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

// Valid reports whether s is internally consistent: no range is inverted
// and Var has no bit that is both known and unknown. A Valid scalar may
// still describe no value at all.
func (s Scalar) Valid() bool {
	return s.Var.Value&s.Var.Mask == 0 &&
		s.SMin <= s.SMax && s.UMin <= s.UMax &&
		s.S32Min <= s.S32Max && s.U32Min <= s.U32Max
}

// IsConst reports whether s holds exactly one value and returns it.
func (s Scalar) IsConst() (uint64, bool) {
	if s.Var.Mask == 0 {
		return s.Var.Value, true
	}
	if s.UMin == s.UMax {
		return s.UMin, true
	}
	if s.SMin == s.SMax {
		return uint64(s.SMin), true
	}
	return 0, false
}

// Within reports whether every value of s is a value of o.
func (s Scalar) Within(o Scalar) bool {
	return s.Var.In(o.Var) &&
		s.SMin >= o.SMin && s.SMax <= o.SMax &&
		s.UMin >= o.UMin && s.UMax <= o.UMax &&
		s.S32Min >= o.S32Min && s.S32Max <= o.S32Max &&
		s.U32Min >= o.U32Min && s.U32Max <= o.U32Max
}

// Join returns a scalar containing every value of s and of o.
func (s Scalar) Join(o Scalar) Scalar {
	r := Scalar{
		Var:  s.Var.Union(o.Var),
		SMin: min(s.SMin, o.SMin), SMax: max(s.SMax, o.SMax),
		UMin: min(s.UMin, o.UMin), UMax: max(s.UMax, o.UMax),
		S32Min: min(s.S32Min, o.S32Min), S32Max: max(s.S32Max, o.S32Max),
		U32Min: min(s.U32Min, o.U32Min), U32Max: max(s.U32Max, o.U32Max),
	}
	if n, ok := r.normalize(); ok {
		return n
	}
	return r
}

// String formats s the way the kernel verifier logs a scalar register: a
// constant as its number, anything else as scalar(...) listing the bounds
// that differ from the defaults and from the bound they mirror (a signed
// bound equal to its unsigned twin, a 32-bit bound equal to the 64-bit one),
// and the known bits as var_off=(value; mask).
func (s Scalar) String() string {
	if v, ok := s.IsConst(); ok && s.Var.Mask == 0 {
		return snum(int64(v))
	}
	var parts []string
	if s.SMin != math.MinInt64 && uint64(s.SMin) != s.UMin {
		parts = append(parts, "smin="+snum(s.SMin))
	}
	if s.SMax != math.MaxInt64 && uint64(s.SMax) != s.UMax {
		parts = append(parts, "smax="+snum(s.SMax))
	}
	if s.UMin != 0 {
		parts = append(parts, "umin="+unum(s.UMin))
	}
	if s.UMax != math.MaxUint64 {
		parts = append(parts, "umax="+unum(s.UMax))
	}
	if s.S32Min != math.MinInt32 && int64(s.S32Min) != s.SMin && uint32(s.S32Min) != s.U32Min {
		parts = append(parts, "smin32="+snum(int64(s.S32Min)))
	}
	if s.S32Max != math.MaxInt32 && int64(s.S32Max) != s.SMax && uint32(s.S32Max) != s.U32Max {
		parts = append(parts, "smax32="+snum(int64(s.S32Max)))
	}
	if s.U32Min != 0 && uint64(s.U32Min) != s.UMin {
		parts = append(parts, "umin32="+unum(uint64(s.U32Min)))
	}
	if s.U32Max != math.MaxUint32 && uint64(s.U32Max) != s.UMax {
		parts = append(parts, "umax32="+unum(uint64(s.U32Max)))
	}
	if s.Var.Mask != math.MaxUint64 || s.Var.Value != 0 {
		parts = append(parts, "var_off="+s.Var.String())
	}
	return "scalar(" + strings.Join(parts, ",") + ")"
}

// snum formats a signed bound: decimal when small, hexadecimal otherwise.
func snum(v int64) string {
	if v >= -1<<16 && v <= 1<<16 {
		return strconv.FormatInt(v, 10)
	}
	if v < 0 {
		return "-0x" + strconv.FormatUint(uint64(-v), 16)
	}
	return "0x" + strconv.FormatUint(uint64(v), 16)
}

// unum formats an unsigned bound: decimal when small, hexadecimal otherwise.
func unum(v uint64) string {
	if v <= 1<<16 {
		return strconv.FormatUint(v, 10)
	}
	return "0x" + strconv.FormatUint(v, 16)
}
