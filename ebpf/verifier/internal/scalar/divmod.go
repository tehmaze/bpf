package scalar

import (
	"math"

	"github.com/tehmaze/bpf/ebpf"
)

// srange is a closed signed interval.
type srange struct{ lo, hi int64 }

func (r srange) union(o srange) srange {
	return srange{min(r.lo, o.lo), max(r.hi, o.hi)}
}

// signedDivMod bounds the signed division or modulo of x by y, both given
// as signed ranges of the operation's width: min and max are the smallest
// and largest value of that width. The result is exact for the instruction
// semantics: division by zero gives 0, modulo by zero leaves x, and
// min / -1 is min (min % -1 is 0). ok is false when no useful range is
// known.
func signedDivMod(op ebpf.ALUOp, x, y srange, lo, hi int64) (srange, bool) {
	var parts []srange
	if y.lo <= 0 && y.hi >= 0 {
		// A zero divisor is possible.
		if op == ebpf.ALUDiv {
			parts = append(parts, srange{0, 0})
		} else {
			parts = append(parts, x)
		}
	}
	if y.hi >= 1 {
		parts = append(parts, signedDivModSide(op, x, srange{max(y.lo, 1), y.hi}, lo, hi))
	}
	if y.lo <= -1 {
		neg := srange{y.lo, min(y.hi, -1)}
		if op == ebpf.ALUDiv && neg.hi == -1 && x.lo == lo {
			// min / -1 is min: the quotient range is not an interval
			// of the corners.
			parts = append(parts, srange{lo, hi})
		} else {
			parts = append(parts, signedDivModSide(op, x, neg, lo, hi))
		}
	}
	if len(parts) == 0 {
		return srange{}, false
	}
	r := parts[0]
	for _, p := range parts[1:] {
		r = r.union(p)
	}
	return r, true
}

// signedDivModSide is signedDivMod for a divisor range that excludes zero
// and, for a division, does not make min / -1 overflow.
func signedDivModSide(op ebpf.ALUOp, x, y srange, lo, hi int64) srange {
	if op == ebpf.ALUDiv {
		// For a fixed divisor the quotient is monotone in the dividend
		// and, for a fixed dividend, in the divisor, so the extremes sit
		// at the corners.
		q := [4]int64{x.lo / y.lo, x.lo / y.hi, x.hi / y.lo, x.hi / y.hi}
		return srange{min(q[0], q[1], q[2], q[3]), max(q[0], q[1], q[2], q[3])}
	}
	// The remainder takes the sign of the dividend and is smaller than the
	// divisor in magnitude.
	var big uint64
	for _, v := range [...]int64{y.lo, y.hi} {
		m := uint64(v)
		if v < 0 {
			m = -m
		}
		big = max(big, m)
	}
	lim := int64(math.MaxInt64)
	if big-1 < uint64(lim) {
		lim = int64(big - 1)
	}
	r := srange{0, 0}
	if x.hi > 0 {
		r.hi = min(x.hi, lim)
	}
	if x.lo < 0 {
		r.lo = max(x.lo, -lim)
	}
	return r
}

// signedDivModScalar is ALUSigned's work for the non-constant case.
func signedDivModScalar(op ebpf.ALUOp, dst, src Scalar, is64 bool) Scalar {
	if is64 {
		r, ok := signedDivMod(op, srange{dst.SMin, dst.SMax}, srange{src.SMin, src.SMax}, math.MinInt64, math.MaxInt64)
		if !ok {
			return Unknown()
		}
		u := Unknown()
		u.SMin, u.SMax = r.lo, r.hi
		return settle(u)
	}
	r, ok := signedDivMod(op, srange{int64(dst.S32Min), int64(dst.S32Max)}, srange{int64(src.S32Min), int64(src.S32Max)}, math.MinInt32, math.MaxInt32)
	if !ok {
		return ZeroExt(4)
	}
	u := Unknown()
	u.S32Min, u.S32Max = int32(r.lo), int32(r.hi)
	return zext32(settle(u))
}
