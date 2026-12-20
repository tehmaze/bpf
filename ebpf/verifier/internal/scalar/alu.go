package scalar

import (
	"math"
	"math/bits"

	"github.com/tehmaze/bpf/ebpf"
)

// ALU returns the result of dst = dst op src. is64 selects ALU64; a 32-bit
// operation works on the low 32 bits of both operands and zero-extends its
// result. ALUNeg ignores src and ALUMov ignores dst. ALUDiv and ALUMod are
// the unsigned forms; see [ALUSigned] for the signed ones. An operation that
// is not an arithmetic one yields [Unknown].
func ALU(op ebpf.ALUOp, dst, src Scalar, is64 bool) Scalar {
	return ALUWith(op, dst, src, is64, true)
}

// ALUWith is [ALU] with a switch for the signed bounds of the AND and OR of
// a value that is all zeros or all ones with a constant, which only newer
// kernels derive.
func ALUWith(op ebpf.ALUOp, dst, src Scalar, is64, signMasks bool) Scalar {
	dst = settle(dst)
	src = settle(src)
	if !is64 {
		dst, src = zext32(dst), zext32(src)
	}
	switch op {
	case ebpf.ALUAdd, ebpf.ALUSub, ebpf.ALUMul, ebpf.ALUDiv, ebpf.ALUMod,
		ebpf.ALUOr, ebpf.ALUAnd, ebpf.ALUXor, ebpf.ALULsh, ebpf.ALURsh,
		ebpf.ALUArsh, ebpf.ALUNeg, ebpf.ALUMov:
	default:
		return Unknown()
	}
	if op == ebpf.ALUNeg {
		src = Const(0)
		op = ebpf.ALUSub
		dst, src = src, dst
	}
	if op == ebpf.ALUMov {
		return settle(src)
	}
	if op == ebpf.ALULsh || op == ebpf.ALURsh || op == ebpf.ALUArsh {
		// A shift by the width or more is undefined, and the verifier
		// does not model it.
		width := uint64(32)
		if is64 {
			width = 64
		}
		if src.UMax >= width {
			return zextIf(Unknown(), !is64)
		}
	}
	if d, ok := dst.IsConst(); ok {
		if s, ok := src.IsConst(); ok {
			return Const(concrete(op, d, s, is64, false))
		}
	}
	var r Scalar
	switch {
	case op == ebpf.ALUArsh && !is64:
		r = arsh32(dst, src)
	default:
		mask := uint64(63)
		if !is64 {
			mask = 31
		}
		r = alu64(op, dst, src, mask, signMasks)
		if !is64 {
			r = extra32(op, dst, src, r, signMasks)
		}
	}
	if !is64 {
		return zext32(settle(r))
	}
	return settle(r)
}

// ALUSigned returns the result of the signed division or modulo dst = dst op
// src (BPF_SDIV, BPF_MOD with offset 1). Division by zero gives 0, modulo by
// zero leaves dst unchanged, INT_MIN / -1 is INT_MIN and INT_MIN % -1 is 0,
// each at the width of the operation. For any other op it is [ALU].
func ALUSigned(op ebpf.ALUOp, dst, src Scalar, is64 bool) Scalar {
	if op != ebpf.ALUDiv && op != ebpf.ALUMod {
		return ALU(op, dst, src, is64)
	}
	dst = settle(dst)
	src = settle(src)
	if is64 {
		if d, ok := dst.IsConst(); ok {
			if s, ok := src.IsConst(); ok {
				return Const(concrete(op, d, s, true, true))
			}
		}
		if dst.SMin >= 0 && src.SMin > 0 {
			return ALU(op, dst, src, true)
		}
		return signedDivModScalar(op, dst, src, true)
	}
	d32, s32 := zext32(dst), zext32(src)
	if d, ok := d32.IsConst(); ok {
		if s, ok := s32.IsConst(); ok {
			return Const(concrete(op, d, s, false, true))
		}
	}
	if dst.S32Min >= 0 && src.S32Min > 0 {
		return ALU(op, dst, src, false)
	}
	return signedDivModScalar(op, d32, s32, false)
}

// concrete computes the instruction on two known values.
func concrete(op ebpf.ALUOp, d, s uint64, is64, signed bool) uint64 {
	if !is64 {
		d, s = uint64(uint32(d)), uint64(uint32(s))
	}
	var r uint64
	switch op {
	case ebpf.ALUAdd:
		r = d + s
	case ebpf.ALUSub:
		r = d - s
	case ebpf.ALUMul:
		r = d * s
	case ebpf.ALUDiv:
		switch {
		case s == 0:
			r = 0
		case !signed:
			r = d / s
		case is64 && int64(s) == -1, !is64 && int32(s) == -1:
			r = -d
		case is64:
			r = uint64(int64(d) / int64(s))
		default:
			r = uint64(uint32(int32(d) / int32(s)))
		}
	case ebpf.ALUMod:
		switch {
		case s == 0:
			r = d
		case !signed:
			r = d % s
		case is64 && int64(s) == -1, !is64 && int32(s) == -1:
			r = 0
		case is64:
			r = uint64(int64(d) % int64(s))
		default:
			r = uint64(uint32(int32(d) % int32(s)))
		}
	case ebpf.ALUOr:
		r = d | s
	case ebpf.ALUAnd:
		r = d & s
	case ebpf.ALUXor:
		r = d ^ s
	case ebpf.ALULsh:
		if is64 {
			r = d << (s & 63)
		} else {
			r = d << (s & 31)
		}
	case ebpf.ALURsh:
		if is64 {
			r = d >> (s & 63)
		} else {
			r = d >> (s & 31)
		}
	case ebpf.ALUArsh:
		if is64 {
			r = uint64(int64(d) >> (s & 63))
		} else {
			r = uint64(uint32(int32(d) >> (s & 31)))
		}
	}
	if !is64 {
		r = uint64(uint32(r))
	}
	return r
}

// settle normalizes s; a scalar that holds no value is returned as it is.
func settle(s Scalar) Scalar {
	if n, ok := s.normalize(); ok {
		return n
	}
	return s
}

// zext32 returns the scalar of the low 32 bits of s, zero extended to 64.
func zext32(s Scalar) Scalar {
	return Scalar{
		Var:  s.Var.Subreg(),
		SMin: int64(s.U32Min), SMax: int64(s.U32Max),
		UMin: uint64(s.U32Min), UMax: uint64(s.U32Max),
		S32Min: s.S32Min, S32Max: s.S32Max,
		U32Min: s.U32Min, U32Max: s.U32Max,
	}
}

// open returns a scalar with the given known bits and 64-bit range and
// nothing known about the 32-bit views or the signed range.
func open(t Tnum, umin, umax uint64) Scalar {
	r := Unknown()
	r.Var = t
	r.UMin, r.UMax = umin, umax
	return r
}

// alu64 is the 64-bit operation; mask is the shift amount mask.
func alu64(op ebpf.ALUOp, a, b Scalar, mask uint64, signMasks bool) Scalar {
	switch op {
	case ebpf.ALUAdd:
		return add64(a, b)
	case ebpf.ALUSub:
		return sub64(a, b)
	case ebpf.ALUMul:
		return mul64(a, b)
	case ebpf.ALUDiv:
		return div64(a, b)
	case ebpf.ALUMod:
		return mod64(a, b)
	case ebpf.ALUAnd:
		r := open(a.Var.And(b.Var), 0, min(a.UMax, b.UMax))
		if signMasks {
			r.SMin, r.SMax = signMask(op, a, b, true)
		}
		return r
	case ebpf.ALUOr:
		r := open(a.Var.Or(b.Var), max(a.UMin, b.UMin), math.MaxUint64)
		if signMasks {
			r.SMin, r.SMax = signMask(op, a, b, true)
		}
		return r
	case ebpf.ALUXor:
		return open(a.Var.Xor(b.Var), 0, math.MaxUint64)
	case ebpf.ALULsh, ebpf.ALURsh, ebpf.ALUArsh:
		return shift64(op, a, b, mask)
	}
	return Unknown()
}

// signMask bounds, as signed numbers, the AND or OR of a and b when one of
// them is a constant and the other is all zeros or all ones, as an
// arithmetic shift by the width minus one leaves it. The result is then the
// constant or zero for an AND, and the constant or -1 for an OR. wide
// selects the 64-bit signed ranges, else the 32-bit ones. Anything else gives
// the full range.
func signMask(op ebpf.ALUOp, a, b Scalar, wide bool) (int64, int64) {
	full := int64(math.MaxInt64)
	if !wide {
		full = math.MaxInt32
	}
	for range 2 {
		if c, ok := b.IsConst(); ok {
			lo, hi := a.SMin, a.SMax
			k := int64(c)
			if !wide {
				lo, hi = int64(a.S32Min), int64(a.S32Max)
				k = int64(int32(uint32(c)))
			}
			if lo >= -1 && hi <= 0 {
				x, y := int64(0), k // the results for all zeros and all ones
				if op == ebpf.ALUOr {
					x, y = k, -1
				}
				switch {
				case hi == 0 && lo == 0:
					return x, x
				case lo == -1 && hi == -1:
					return y, y
				}
				return min(x, y), max(x, y)
			}
		}
		a, b = b, a
	}
	return -full - 1, full
}

func add64(a, b Scalar) Scalar {
	r := open(a.Var.Add(b.Var), 0, math.MaxUint64)
	lo, c1 := bits.Add64(a.UMin, b.UMin, 0)
	hi, c2 := bits.Add64(a.UMax, b.UMax, 0)
	if c1 == c2 {
		r.UMin, r.UMax = lo, hi
	}
	slo, o1 := addOvf(a.SMin, b.SMin)
	shi, o2 := addOvf(a.SMax, b.SMax)
	if o1 == o2 {
		r.SMin, r.SMax = slo, shi
	}
	return r
}

// addOvf returns x+y and the direction of an overflow: 0 none, +1 or -1.
func addOvf(x, y int64) (int64, int) {
	s := x + y
	if (x >= 0) == (y >= 0) && (s >= 0) != (x >= 0) {
		if x >= 0 {
			return s, 1
		}
		return s, -1
	}
	return s, 0
}

// subOvf returns x-y and the direction of an overflow: 0 none, +1 or -1.
func subOvf(x, y int64) (int64, int) {
	s := x - y
	if (x >= 0) != (y >= 0) && (s >= 0) != (x >= 0) {
		if x >= 0 {
			return s, 1
		}
		return s, -1
	}
	return s, 0
}

func sub64(a, b Scalar) Scalar {
	r := open(a.Var.Sub(b.Var), 0, math.MaxUint64)
	lo, c1 := bits.Sub64(a.UMin, b.UMax, 0)
	hi, c2 := bits.Sub64(a.UMax, b.UMin, 0)
	if c1 == c2 {
		r.UMin, r.UMax = lo, hi
	}
	slo, o1 := subOvf(a.SMin, b.SMax)
	shi, o2 := subOvf(a.SMax, b.SMin)
	if o1 == o2 {
		r.SMin, r.SMax = slo, shi
	}
	return r
}

func mul64(a, b Scalar) Scalar {
	r := open(a.Var.Mul(b.Var), 0, math.MaxUint64)
	hiBits, hi := bits.Mul64(a.UMax, b.UMax)
	if hiBits == 0 {
		r.UMin, r.UMax = a.UMin*b.UMin, hi
		if hi <= math.MaxInt64 && a.SMin >= 0 && b.SMin >= 0 {
			r.SMin, r.SMax = int64(r.UMin), int64(hi)
		}
	}
	if fits32(a) && fits32(b) {
		p := [4]int64{a.SMin * b.SMin, a.SMin * b.SMax, a.SMax * b.SMin, a.SMax * b.SMax}
		r.SMin = max(r.SMin, min(p[0], p[1], p[2], p[3]))
		r.SMax = min(r.SMax, max(p[0], p[1], p[2], p[3]))
	}
	return r
}

// fits32 reports whether the signed range of s lies within an int32.
func fits32(s Scalar) bool {
	return s.SMin >= math.MinInt32 && s.SMax <= math.MaxInt32
}

func div64(a, b Scalar) Scalar {
	if b.UMax == 0 {
		return Const(0)
	}
	umin := uint64(0)
	if b.UMin != 0 {
		umin = a.UMin / b.UMax
	}
	umax := a.UMax / max(b.UMin, 1)
	return open(TnumUnknown(), umin, umax)
}

func mod64(a, b Scalar) Scalar {
	if b.UMax == 0 {
		return a
	}
	if c, ok := b.IsConst(); ok && c&(c-1) == 0 {
		return alu64(ebpf.ALUAnd, a, Const(c-1), 63, false)
	}
	if b.UMin > a.UMax {
		return a
	}
	umax := a.UMax
	if b.UMin != 0 {
		umax = min(umax, b.UMax-1)
	}
	return open(TnumUnknown(), 0, umax)
}

// amounts returns the range of shift amounts src can take under mask.
func amounts(src Scalar, mask uint64) (kmin, kmax uint) {
	if src.UMax <= mask {
		return uint(src.UMin), uint(src.UMax)
	}
	if c, ok := src.IsConst(); ok {
		return uint(c & mask), uint(c & mask)
	}
	return 0, uint(mask)
}

func shift64(op ebpf.ALUOp, a, b Scalar, mask uint64) Scalar {
	kmin, kmax := amounts(b, mask)
	if c, ok := b.IsConst(); ok {
		kmin, kmax = uint(c&mask), uint(c&mask)
	}
	exact := kmin == kmax
	switch op {
	case ebpf.ALULsh:
		r := Unknown()
		if exact {
			r.Var = a.Var.Lsh(kmin)
		} else {
			r.Var.Value, r.Var.Mask = 0, ^uint64(0)<<kmin
		}
		if uint(bits.Len64(a.UMax))+kmax <= 64 {
			r.UMin, r.UMax = a.UMin<<kmin, a.UMax<<kmax
		}
		if exact && kmin == 32 {
			// The result is the low half as a signed number, times
			// 2^32. The kernel uses only the bounds that are not
			// negative.
			if a.S32Max >= 0 {
				r.SMax = int64(a.S32Max) << 32
			}
			if a.S32Min >= 0 {
				r.SMin = int64(a.S32Min) << 32
			}
		}
		return r
	case ebpf.ALURsh:
		r := Unknown()
		if exact {
			r.Var = a.Var.Rsh(kmin)
		} else {
			r.Var.Value, r.Var.Mask = 0, ^uint64(0)>>kmin
		}
		r.UMin, r.UMax = a.UMin>>kmax, a.UMax>>kmin
		return r
	}
	r := Unknown()
	if exact {
		r.Var = a.Var.Arsh(kmin, 64)
	}
	if a.SMin < 0 {
		r.SMin = a.SMin >> kmin
	} else {
		r.SMin = a.SMin >> kmax
	}
	if a.SMax < 0 {
		r.SMax = a.SMax >> kmax
	} else {
		r.SMax = a.SMax >> kmin
	}
	return r
}

// arsh32 is the 32-bit arithmetic shift of the low half of a; a and b are
// zero-extended views.
func arsh32(a, b Scalar) Scalar {
	kmin, kmax := amounts(b, 31)
	if c, ok := b.IsConst(); ok {
		kmin, kmax = uint(c&31), uint(c&31)
	}
	r := Unknown()
	r.Var = Tnum{Mask: lo32}
	if kmin == kmax {
		r.Var = a.Var.Arsh(kmin, 32)
	}
	r.UMax, r.SMax = lo32, int64(lo32)
	r.SMin = 0
	if a.S32Min < 0 {
		r.S32Min = a.S32Min >> kmin
	} else {
		r.S32Min = a.S32Min >> kmax
	}
	if a.S32Max < 0 {
		r.S32Max = a.S32Max >> kmax
	} else {
		r.S32Max = a.S32Max >> kmin
	}
	return r
}

// extra32 adds what the signed 32-bit view knows about add and subtract to
// r, the 64-bit result over zero-extended operands.
func extra32(op ebpf.ALUOp, a, b, r Scalar, signMasks bool) Scalar {
	var lo, hi int64
	switch op {
	case ebpf.ALUAdd:
		lo, hi = int64(a.S32Min)+int64(b.S32Min), int64(a.S32Max)+int64(b.S32Max)
	case ebpf.ALUSub:
		lo, hi = int64(a.S32Min)-int64(b.S32Max), int64(a.S32Max)-int64(b.S32Min)
	case ebpf.ALUAnd, ebpf.ALUOr:
		if !signMasks {
			return r
		}
		l, h := signMask(op, a, b, false)
		r.S32Min, r.S32Max = int32(l), int32(h)
		return r
	default:
		return r
	}
	if lo >= math.MinInt32 && hi <= math.MaxInt32 {
		r.S32Min, r.S32Max = int32(lo), int32(hi)
	}
	return r
}

// zextIf returns s zero-extended from 32 bits when narrow is set.
func zextIf(s Scalar, narrow bool) Scalar {
	if narrow {
		return zext32(s)
	}
	return s
}
