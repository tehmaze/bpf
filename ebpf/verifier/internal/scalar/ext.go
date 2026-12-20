package scalar

import (
	"math"
	"math/bits"
)

// truncate returns the low bytes bytes of s, zero extended.
func truncate(s Scalar, bytes int) Scalar {
	s = settle(s)
	if bytes >= 8 {
		return s
	}
	n := 8 * uint(bytes)
	m := uint64(1)<<n - 1
	v := s
	if bytes <= 4 {
		v = zext32(s)
	}
	r := Unknown()
	r.Var = v.Var.Cast(bytes)
	if v.UMin>>n == v.UMax>>n {
		r.UMin, r.UMax = v.UMin&m, v.UMax&m
	} else {
		r.UMin, r.UMax = 0, m
	}
	return settle(r)
}

// Movsx returns the sign extension of the low nbits bits of src (8, 16 or
// 32), as BPF_MOVSX does. With is64 the result is the 64-bit sign extension;
// otherwise it is sign extended to 32 bits and zero extended from there.
func Movsx(src Scalar, nbits int, is64 bool) Scalar {
	if nbits != 8 && nbits != 16 && nbits != 32 {
		return Unknown()
	}
	t := truncate(src, nbits/8)
	n := uint(nbits)
	low := uint64(1)<<n - 1
	half := uint64(1) << (n - 1)
	r := Unknown()
	r.Var = t.Var
	switch {
	case t.Var.Mask&half != 0:
		r.Var.Mask |= ^low
	case t.Var.Value&half != 0:
		r.Var.Value |= ^low
	}
	switch {
	case t.UMax < half:
		r.SMin, r.SMax = int64(t.UMin), int64(t.UMax)
		r.UMin, r.UMax = t.UMin, t.UMax
	case t.UMin >= half:
		r.SMin, r.SMax = int64(t.UMin|^low), int64(t.UMax|^low)
		r.UMin, r.UMax = t.UMin|^low, t.UMax|^low
	default:
		r.SMin, r.SMax = -int64(half), int64(half)-1
	}
	r = settle(r)
	if !is64 {
		return zext32(r)
	}
	return r
}

// End returns dst converted by a BPF_END instruction on nbits bits (16, 32 or
// 64) of dst. The model is little-endian: converting to little-endian only
// truncates, converting to big-endian swaps the bytes. bswap selects the
// ALU64 form, which always swaps. The result is zero-extended from nbits.
func End(dst Scalar, nbits int, toBE bool, bswap bool) Scalar {
	bytes := 8
	switch nbits {
	case 16:
		bytes = 2
	case 32:
		bytes = 4
	}
	t := truncate(dst, bytes)
	if !toBE && !bswap {
		return t
	}
	r := Unknown()
	r.Var = Tnum{Value: reverse(t.Var.Value, bytes), Mask: reverse(t.Var.Mask, bytes)}
	return settle(r)
}

// reverse swaps the low n bytes of v.
func reverse(v uint64, n int) uint64 {
	return bits.ReverseBytes64(v) >> (64 - 8*uint(n))
}

// ZeroExt returns the scalar of an unknown value loaded by an unsigned load
// of bytes bytes (1, 2, 4 or 8).
func ZeroExt(bytes int) Scalar {
	if bytes >= 8 || bytes < 1 {
		return Unknown()
	}
	m := uint64(1)<<(8*uint(bytes)) - 1
	r := Unknown()
	r.Var = Tnum{Mask: m}
	r.UMax, r.SMax = m, int64(m)
	r.SMin = 0
	return settle(r)
}

// SignExt returns the scalar of an unknown value loaded by a sign-extending
// load of bytes bytes (1, 2 or 4).
func SignExt(bytes int) Scalar {
	if bytes >= 8 || bytes < 1 {
		return Unknown()
	}
	n := 8*uint(bytes) - 1
	r := Unknown()
	r.SMin, r.SMax = -int64(1)<<n, int64(1)<<n-1
	if bytes < 4 {
		r.S32Min, r.S32Max = int32(r.SMin), int32(r.SMax)
	} else {
		r.S32Min, r.S32Max = math.MinInt32, math.MaxInt32
	}
	return settle(r)
}
