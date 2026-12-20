package scalar

import (
	"fmt"
	"math/bits"
)

// Tnum is a tristate number: the bits set in Mask are unknown, every other
// bit equals the bit of Value. Value and Mask never share a set bit.
type Tnum struct {
	Value uint64
	Mask  uint64
}

// TnumConst returns the tnum of exactly v.
func TnumConst(v uint64) Tnum { return Tnum{Value: v} }

// TnumUnknown returns the tnum with every bit unknown.
func TnumUnknown() Tnum { return Tnum{Mask: ^uint64(0)} }

// Contains reports whether v is one of the values of t.
func (t Tnum) Contains(v uint64) bool { return v&^t.Mask == t.Value }

// String formats t as (value; mask), both in hexadecimal.
func (t Tnum) String() string { return fmt.Sprintf("(%#x; %#x)", t.Value, t.Mask) }

// IsConst reports whether t has exactly one value.
func (t Tnum) IsConst() bool { return t.Mask == 0 }

// In reports whether every value of t is a value of o.
func (t Tnum) In(o Tnum) bool {
	if t.Mask&^o.Mask != 0 {
		return false
	}
	return (t.Value^o.Value)&^o.Mask == 0
}

// Min returns the smallest value of t as an unsigned number.
func (t Tnum) Min() uint64 { return t.Value }

// Max returns the largest value of t as an unsigned number.
func (t Tnum) Max() uint64 { return t.Value | t.Mask }

// Add returns the tnum of every sum of a value of t and a value of o.
func (t Tnum) Add(o Tnum) Tnum {
	sm := t.Mask + o.Mask
	sv := t.Value + o.Value
	sigma := sm + sv
	chi := sigma ^ sv
	mu := chi | t.Mask | o.Mask
	return Tnum{Value: sv &^ mu, Mask: mu}
}

// Sub returns the tnum of every difference of a value of t and a value of o.
func (t Tnum) Sub(o Tnum) Tnum {
	dv := t.Value - o.Value
	alpha := dv + t.Mask
	beta := dv - o.Mask
	chi := alpha ^ beta
	mu := chi | t.Mask | o.Mask
	return Tnum{Value: dv &^ mu, Mask: mu}
}

// Neg returns the tnum of the two's complement negation of every value of t.
func (t Tnum) Neg() Tnum { return TnumConst(0).Sub(t) }

// Mul returns the tnum of every product of a value of t and a value of o,
// modulo 2^64.
func (t Tnum) Mul(o Tnum) Tnum {
	acc := TnumConst(t.Value * o.Value)
	var accM Tnum
	a, b := t, o
	for a.Value != 0 || a.Mask != 0 {
		switch {
		case a.Value&1 != 0:
			accM = accM.Add(Tnum{Mask: b.Mask})
		case a.Mask&1 != 0:
			accM = accM.Add(Tnum{Mask: b.Value | b.Mask})
		}
		a = a.Rsh(1)
		b = b.Lsh(1)
	}
	return acc.Add(accM)
}

// And returns the tnum of the bitwise and.
func (t Tnum) And(o Tnum) Tnum {
	alpha := t.Value | t.Mask
	beta := o.Value | o.Mask
	v := t.Value & o.Value
	return Tnum{Value: v, Mask: alpha & beta &^ v}
}

// Or returns the tnum of the bitwise or.
func (t Tnum) Or(o Tnum) Tnum {
	v := t.Value | o.Value
	mu := t.Mask | o.Mask
	return Tnum{Value: v, Mask: mu &^ v}
}

// Xor returns the tnum of the bitwise exclusive or.
func (t Tnum) Xor(o Tnum) Tnum {
	v := t.Value ^ o.Value
	mu := t.Mask | o.Mask
	return Tnum{Value: v &^ mu, Mask: mu}
}

// Lsh returns t shifted left by n bits, 0 <= n < 64.
func (t Tnum) Lsh(n uint) Tnum { return Tnum{Value: t.Value << n, Mask: t.Mask << n} }

// Rsh returns t shifted right by n bits, zero filling, 0 <= n < 64.
func (t Tnum) Rsh(n uint) Tnum { return Tnum{Value: t.Value >> n, Mask: t.Mask >> n} }

// Arsh returns t shifted right by n bits, replicating the sign bit. width is
// 32 or 64: for 32 only the low 32 bits take part and the result is zero
// extended, as for a 32-bit ALU instruction.
func (t Tnum) Arsh(n uint, width int) Tnum {
	if width == 32 {
		return Tnum{
			Value: uint64(uint32(int32(uint32(t.Value)) >> n)),
			Mask:  uint64(uint32(int32(uint32(t.Mask)) >> n)),
		}
	}
	return Tnum{
		Value: uint64(int64(t.Value) >> n),
		Mask:  uint64(int64(t.Mask) >> n),
	}
}

// Cast truncates t to its low bytes bytes (1, 2, 4 or 8), zero extending.
func (t Tnum) Cast(bytes int) Tnum {
	if bytes >= 8 {
		return t
	}
	m := uint64(1)<<(8*uint(bytes)) - 1
	return Tnum{Value: t.Value & m, Mask: t.Mask & m}
}

// Subreg returns the low 32 bits of t, zero extended.
func (t Tnum) Subreg() Tnum { return t.Cast(4) }

// ClearSubreg returns t with its low 32 bits cleared to zero.
func (t Tnum) ClearSubreg() Tnum {
	const hi = ^uint64(0xffffffff)
	return Tnum{Value: t.Value & hi, Mask: t.Mask & hi}
}

// Intersect returns the tnum of the values both t and o contain. If they
// share no value (see [Tnum.Disjoint]) the result is arbitrary.
func (t Tnum) Intersect(o Tnum) Tnum {
	v := t.Value | o.Value
	mu := t.Mask & o.Mask
	return Tnum{Value: v &^ mu, Mask: mu}
}

// With is [Tnum.Intersect]: t refined by what o also knows.
func (t Tnum) With(o Tnum) Tnum { return t.Intersect(o) }

// Disjoint reports whether t and o definitely have no value in common.
func (t Tnum) Disjoint(o Tnum) bool {
	return (t.Value^o.Value)&^(t.Mask|o.Mask) != 0
}

// Union returns the smallest tnum containing every value of t and of o.
func (t Tnum) Union(o Tnum) Tnum {
	mu := t.Mask | o.Mask | (t.Value ^ o.Value)
	return Tnum{Value: t.Value &^ mu, Mask: mu}
}

// Range returns a tnum containing every value in [min, max], unsigned.
func Range(min, max uint64) Tnum {
	chi := min ^ max
	n := bits.Len64(chi)
	if n >= 64 {
		return TnumUnknown()
	}
	delta := uint64(1)<<uint(n) - 1
	return Tnum{Value: min &^ delta, Mask: delta}
}
