package scalar

import (
	"math"

	"github.com/tehmaze/bpf/ebpf"
)

// opNotSet is the fall-through of JumpSET: a & b == 0.
const opNotSet ebpf.JumpOp = 0xff

// view is one width of a scalar: the 64-bit fields, or the 32-bit fields
// widened.
type view struct {
	t          Tnum
	umin, umax uint64
	smin, smax int64
}

func (s Scalar) view(is32 bool) view {
	if is32 {
		return view{
			t:    s.Var.Subreg(),
			umin: uint64(s.U32Min), umax: uint64(s.U32Max),
			smin: int64(s.S32Min), smax: int64(s.S32Max),
		}
	}
	return view{t: s.Var, umin: s.UMin, umax: s.UMax, smin: s.SMin, smax: s.SMax}
}

// store writes v back as the view of s and reports whether it is non-empty.
func (s Scalar) store(v view, is32 bool) (Scalar, bool) {
	if v.umin > v.umax || v.smin > v.smax || v.t.Value&v.t.Mask != 0 {
		return s, false
	}
	if is32 {
		if v.smin < math.MinInt32 || v.smax > math.MaxInt32 || v.umax > math.MaxUint32 {
			return s, false
		}
		s.U32Min, s.U32Max = uint32(v.umin), uint32(v.umax)
		s.S32Min, s.S32Max = int32(v.smin), int32(v.smax)
		s.Var = Tnum{
			Value: s.Var.Value&^lo32 | v.t.Value,
			Mask:  s.Var.Mask&^lo32 | v.t.Mask,
		}
	} else {
		s.UMin, s.UMax = v.umin, v.umax
		s.SMin, s.SMax = v.smin, v.smax
		s.Var = v.t
	}
	return s.normalize()
}

// Quirks selects the behaviour of older kernels in [BranchWith] and
// [EndWith]. The zero value is the oldest behaviour; [Newest] is the current
// one.
type Quirks struct {
	// RangeBranch prunes an == or != comparison, and a bit test, that the
	// ranges prove impossible. Without it the path is only pruned when both
	// operands are single values.
	RangeBranch bool

	// ExcludeEnds removes the value of a single-valued operand from the end
	// of the other operand's range after a != comparison.
	ExcludeEnds bool

	// EndBounds keeps the known bits of the operand through byte swaps.
	EndBounds bool
}

// Newest is the behaviour of the latest kernel.
var Newest = Quirks{RangeBranch: true, ExcludeEnds: true, EndBounds: true}

// Branch refines a and b for a conditional jump "if a op b". ta and tb
// describe the operands when the jump is taken, fa and fb when it falls
// through; taken and fall tell which of the two paths can happen at
// all. With is32 only the low 32 bits are compared, and only what that
// proves about them is refined. A path that cannot happen returns the
// operands as given.
func Branch(op ebpf.JumpOp, a, b Scalar, is32 bool) (ta, tb, fa, fb Scalar, taken, fall bool) {
	return BranchWith(op, a, b, is32, Newest)
}

// BranchWith is [Branch] with the behaviour of the kernel q describes. A path
// that the kernel would still explore but that the ranges rule out is
// reported as possible, with the operands the kernel would give it.
func BranchWith(op ebpf.JumpOp, a, b Scalar, is32 bool, q Quirks) (ta, tb, fa, fb Scalar, taken, fall bool) {
	a, b = settle(a), settle(b)
	if op == ebpf.JumpA {
		return a, b, a, b, true, false
	}
	ta, tb, taken = refine(op, a, b, is32, q)
	neg, ok := negate(op)
	if !ok {
		return ta, tb, a, b, taken, true
	}
	fa, fb, fall = refine(neg, a, b, is32, q)
	if q.RangeBranch {
		return
	}
	// Older kernels decide a test only when the second operand is a single
	// value, and an equality or bit test only when the first one is too.
	_, ca := constOf(a, is32)
	_, cb := constOf(b, is32)
	if cb && (ca || !(op == ebpf.JumpEQ || op == ebpf.JumpNE || op == ebpf.JumpSET)) {
		return
	}
	if !taken {
		ta, tb = forced(op == ebpf.JumpEQ, a, b, is32)
		taken = true
	}
	if !fall {
		fa, fb = forced(op == ebpf.JumpNE, a, b, is32)
		fall = true
	}
	return
}

// constOf returns the value of s when it is a single one at the given width.
func constOf(s Scalar, is32 bool) (uint64, bool) {
	if is32 {
		if s.U32Min == s.U32Max {
			return uint64(s.U32Min), true
		}
		return 0, false
	}
	return s.IsConst()
}

// forced returns the operands of an equality path that the ranges rule out
// but an older kernel explores: the operand opposite a single value becomes
// that value.
func forced(equal bool, a, b Scalar, is32 bool) (Scalar, Scalar) {
	if !equal {
		return a, b
	}
	if v, ok := constOf(b, is32); ok {
		return setKnown(a, v, is32), b
	}
	if v, ok := constOf(a, is32); ok {
		return a, setKnown(b, v, is32)
	}
	return a, b
}

// setKnown returns s with the value v, or its low half for is32.
func setKnown(s Scalar, v uint64, is32 bool) Scalar {
	if !is32 {
		return Const(v)
	}
	r := s
	r.Var = Tnum{Value: s.Var.Value&^lo32 | uint64(uint32(v)), Mask: s.Var.Mask &^ lo32}
	r.U32Min, r.U32Max = uint32(v), uint32(v)
	r.S32Min, r.S32Max = int32(uint32(v)), int32(uint32(v))
	if n, ok := r.normalize(); ok {
		return n
	}
	u := Unknown()
	u.Var = Tnum{Value: uint64(uint32(v)), Mask: ^lo32}
	u.U32Min, u.U32Max = uint32(v), uint32(v)
	u.S32Min, u.S32Max = int32(uint32(v)), int32(uint32(v))
	return settle(u)
}

func negate(op ebpf.JumpOp) (ebpf.JumpOp, bool) {
	switch op {
	case ebpf.JumpEQ:
		return ebpf.JumpNE, true
	case ebpf.JumpNE:
		return ebpf.JumpEQ, true
	case ebpf.JumpGT:
		return ebpf.JumpLE, true
	case ebpf.JumpGE:
		return ebpf.JumpLT, true
	case ebpf.JumpLT:
		return ebpf.JumpGE, true
	case ebpf.JumpLE:
		return ebpf.JumpGT, true
	case ebpf.JumpSGT:
		return ebpf.JumpSLE, true
	case ebpf.JumpSGE:
		return ebpf.JumpSLT, true
	case ebpf.JumpSLT:
		return ebpf.JumpSGE, true
	case ebpf.JumpSLE:
		return ebpf.JumpSGT, true
	case ebpf.JumpSET:
		return opNotSet, true
	case opNotSet:
		return ebpf.JumpSET, true
	}
	return 0, false
}

// refine narrows a and b under the condition and reports feasibility.
func refine(op ebpf.JumpOp, a, b Scalar, is32 bool, q Quirks) (Scalar, Scalar, bool) {
	va, vb := a.view(is32), b.view(is32)
	ok := true
	switch op {
	case ebpf.JumpEQ:
		va, vb, ok = refineEq(va, vb)
	case ebpf.JumpNE:
		va, vb, ok = refineNe(va, vb, q.ExcludeEnds)
	case ebpf.JumpGT:
		vb, va, ok = less(vb, va, true, false)
	case ebpf.JumpGE:
		vb, va, ok = less(vb, va, false, false)
	case ebpf.JumpLT:
		va, vb, ok = less(va, vb, true, false)
	case ebpf.JumpLE:
		va, vb, ok = less(va, vb, false, false)
	case ebpf.JumpSGT:
		vb, va, ok = less(vb, va, true, true)
	case ebpf.JumpSGE:
		vb, va, ok = less(vb, va, false, true)
	case ebpf.JumpSLT:
		va, vb, ok = less(va, vb, true, true)
	case ebpf.JumpSLE:
		va, vb, ok = less(va, vb, false, true)
	case ebpf.JumpSET:
		va, vb, ok = refineSet(va, vb)
	case opNotSet:
		va, vb, ok = refineNotSet(va, vb)
	}
	if !ok {
		return a, b, false
	}
	ra, ok1 := a.store(va, is32)
	rb, ok2 := b.store(vb, is32)
	if !ok1 || !ok2 {
		return a, b, false
	}
	return ra, rb, true
}

func refineEq(a, b view) (view, view, bool) {
	if a.t.Disjoint(b.t) {
		return a, b, false
	}
	a.t = a.t.Intersect(b.t)
	a.umin, a.umax = max(a.umin, b.umin), min(a.umax, b.umax)
	a.smin, a.smax = max(a.smin, b.smin), min(a.smax, b.smax)
	return a, a, true
}

func refineNe(a, b view, ends bool) (view, view, bool) {
	if a.umin == a.umax && b.umin == b.umax && a.umin == b.umin {
		return a, b, false
	}
	if ends {
		a = exclude(a, b)
		b = exclude(b, a)
	}
	return a, b, true
}

// exclude removes from a the value of o when o is a single value sitting on
// an end of one of the ranges of a.
func exclude(a, o view) view {
	if o.umin == o.umax {
		if a.umin == o.umin && a.umin != math.MaxUint64 {
			a.umin++
		} else if a.umax == o.umin && a.umax != 0 {
			a.umax--
		}
	}
	if o.smin == o.smax {
		if a.smin == o.smin && a.smin != math.MaxInt64 {
			a.smin++
		} else if a.smax == o.smin && a.smax != math.MinInt64 {
			a.smax--
		}
	}
	return a
}

// less narrows x and y under x < y (strict) or x <= y.
func less(x, y view, strict, signed bool) (view, view, bool) {
	if signed {
		if strict {
			if y.smax == math.MinInt64 || x.smin == math.MaxInt64 {
				return x, y, false
			}
			x.smax = min(x.smax, y.smax-1)
			y.smin = max(y.smin, x.smin+1)
		} else {
			x.smax = min(x.smax, y.smax)
			y.smin = max(y.smin, x.smin)
		}
		return x, y, true
	}
	if strict {
		if y.umax == 0 || x.umin == math.MaxUint64 {
			return x, y, false
		}
		x.umax = min(x.umax, y.umax-1)
		y.umin = max(y.umin, x.umin+1)
	} else {
		x.umax = min(x.umax, y.umax)
		y.umin = max(y.umin, x.umin)
	}
	return x, y, true
}

func refineSet(a, b view) (view, view, bool) {
	if (a.t.Value|a.t.Mask)&(b.t.Value|b.t.Mask) == 0 {
		return a, b, false
	}
	if b.t.Mask == 0 && b.t.Value&(b.t.Value-1) == 0 {
		a.t = Tnum{Value: a.t.Value | b.t.Value, Mask: a.t.Mask &^ b.t.Value}
	}
	if a.t.Mask == 0 && a.t.Value&(a.t.Value-1) == 0 {
		b.t = Tnum{Value: b.t.Value | a.t.Value, Mask: b.t.Mask &^ a.t.Value}
	}
	return a, b, true
}

func refineNotSet(a, b view) (view, view, bool) {
	if a.t.Value&b.t.Value != 0 {
		return a, b, false
	}
	a.t.Mask &^= b.t.Value
	b.t.Mask &^= a.t.Value
	return a, b, true
}
