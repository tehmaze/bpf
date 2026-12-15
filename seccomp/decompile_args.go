package seccomp

import (
	"fmt"
	"math/bits"
	"slices"
)

const max64 = ^uint64(0)

// maskEq is a 64-bit masked equality: arg & m == v.
type maskEq struct{ m, v uint64 }

// argReg is a region of one 64-bit argument: an interval minus points,
// intersected with an optional masked equality.
type argReg struct {
	lo, hi uint64
	ne     []uint64 // sorted
	me     maskEq
}

func fullReg() argReg { return argReg{hi: max64} }

func (r argReg) key() string {
	return fmt.Sprintf("%x-%x/%x/%x:%x", r.lo, r.hi, r.ne, r.me.m, r.me.v)
}

// andMask merges two masked equalities; ok is false on conflict.
func (a maskEq) and(b maskEq) (maskEq, bool) {
	if (a.v^b.v)&a.m&b.m != 0 {
		return a, false
	}
	return maskEq{a.m | b.m, a.v&^b.m | b.v}, true
}

const maxRegions = 1 << 12

// effRange returns the value range of w, or the full range when the range
// only reflects the known bits.
func (w wcons) effRange() (lo, hi uint32) {
	flo, fhi := uint32(0), uint32(max32)
	if w.km == max32 {
		return w.kv, w.kv
	}
	if w.km != 0 {
		flo, _ = nextMatch(0, w.km, w.kv)
		fhi, _ = prevMatch(max32, w.km, w.kv)
	}
	if w.lo == flo && w.hi == fhi {
		return 0, max32
	}
	return w.lo, w.hi
}

// wordRegions turns the constraints on the high and low words of one
// argument into disjoint regions of the 64-bit argument.
func wordRegions(h, l wcons) ([]argReg, error) {
	if h.free() && l.free() {
		return []argReg{fullReg()}, nil
	}
	var nme []maskEq
	var regs []argReg
	splitNots := func(w wcons, shift uint, partialOnly bool) (points []uint32) {
		for n := w.nots; n != nil; n = n.next {
			if n.m == max32 && !partialOnly {
				points = append(points, n.v)
			} else {
				nme = append(nme, maskEq{uint64(n.m) << shift, uint64(n.v) << shift})
			}
		}
		slices.Sort(points)
		return slices.Compact(points)
	}
	hlo, hhi := h.effRange()
	llo, lhi := l.effRange()
	var lme maskEq
	if l.km != 0 {
		lme = maskEq{uint64(l.km), uint64(l.kv)}
	}
	if hlo == hhi {
		base := uint64(hlo) << 32
		r := argReg{lo: base | uint64(llo), hi: base | uint64(lhi), me: lme}
		for _, v := range splitNots(l, 0, false) {
			if x := base | uint64(v); x >= r.lo && x <= r.hi {
				r.ne = append(r.ne, x)
			}
		}
		regs = []argReg{r}
	} else {
		if llo != 0 || lhi != max32 {
			if llo != lhi {
				return nil, fmt.Errorf("%w: a condition constrains both halves of a 64-bit argument as ranges", ErrNotRepresentable)
			}
			var ok bool
			if lme, ok = lme.and(maskEq{max32, uint64(llo)}); !ok {
				return nil, nil
			}
		}
		me := lme
		if h.km != 0 {
			var ok bool
			if me, ok = me.and(maskEq{uint64(h.km) << 32, uint64(h.kv) << 32}); !ok {
				return nil, nil
			}
		}
		splitNots(l, 0, true) // every excluded low value is a masked inequality here
		hp := splitNots(h, 32, false)
		cur := uint64(hlo)
		for _, p := range hp {
			if uint64(p) < cur || p > hhi {
				continue
			}
			if uint64(p) > cur {
				regs = append(regs, argReg{lo: cur << 32, hi: uint64(p-1)<<32 | max32, me: me})
			}
			cur = uint64(p) + 1
		}
		if cur <= uint64(hhi) {
			regs = append(regs, argReg{lo: cur << 32, hi: uint64(hhi)<<32 | max32, me: me})
		}
	}
	for _, m := range nme {
		var next []argReg
		for _, r := range regs {
			for _, p := range negateMask(m) {
				me, ok := r.me.and(p)
				if !ok {
					continue
				}
				nr := r
				nr.me = me
				next = append(next, nr)
			}
		}
		regs = next
		if len(regs) > maxRegions {
			return nil, fmt.Errorf("%w: too many regions for one argument", ErrNotRepresentable)
		}
	}
	return regs, nil
}

// negateMask splits arg&m != v into disjoint masked equalities.
func negateMask(x maskEq) []maskEq {
	var out []maskEq
	var prefix uint64
	for b := x.m; b != 0; b &= b - 1 {
		bit := uint64(1) << bits.TrailingZeros64(b)
		out = append(out, maskEq{prefix | bit, x.v&prefix | ^x.v&bit})
		prefix |= bit
	}
	return out
}

// regConds renders a region as conditions on argument arg.
func regConds(arg uint8, r argReg) []Cond {
	var cs []Cond
	switch {
	case r.lo == r.hi:
		cs = append(cs, Cond{Arg: arg, Op: OpEqual, Value: r.lo})
	case r.lo&max32 == 0 && r.hi&max32 == max32 && r.lo>>32 == r.hi>>32 && r.me.m == 0 && len(r.ne) == 0:
		// one value of the high word: a masked equality, as libseccomp spells it
		cs = append(cs, Cond{Arg: arg, Op: OpMaskedEqual, Value: 0xffffffff00000000, ValueTwo: r.lo})
	case r.lo == 1 && r.hi == max64:
		cs = append(cs, Cond{Arg: arg, Op: OpNotEqual, Value: 0})
	case r.lo == 0 && r.hi == max64-1:
		cs = append(cs, Cond{Arg: arg, Op: OpNotEqual, Value: max64})
	default:
		if r.lo > 0 {
			cs = append(cs, Cond{Arg: arg, Op: OpGreaterEqual, Value: r.lo})
		}
		if r.hi < max64 {
			cs = append(cs, Cond{Arg: arg, Op: OpLessEqual, Value: r.hi})
		}
	}
	if r.lo != r.hi {
		for _, v := range r.ne {
			cs = append(cs, Cond{Arg: arg, Op: OpNotEqual, Value: v})
		}
		if r.me.m != 0 {
			cs = append(cs, Cond{Arg: arg, Op: OpMaskedEqual, Value: r.me.m, ValueTwo: r.me.v})
		}
	}
	return cs
}

// box is a conjunction over the six arguments with one action.
type box struct {
	act  uint32
	regs [6]argReg
}

// leafBoxes expands a leaf into disjoint boxes over the arguments.
//
// On a 32-bit architecture (arch32) rules compare only the low word of each
// argument, as libseccomp's programs do and [Policy.Compile] emits: the high
// word is free, taken as zero, and a region reaching 0xffffffff is widened to
// the end of the 64-bit range, so that the rule reads like its 64-bit twin. A
// program that tests a high word there cannot be expressed and is rejected.
func (d *decompiler) leafBoxes(lf *leaf, arch32 bool) ([]box, error) {
	boxes := []box{{act: lf.act}}
	for i := 0; i < 6; i++ {
		lo, hi := 4+2*i, 5+2*i
		if !d.littleEndian {
			lo, hi = hi, lo
		}
		h := lf.w[hi]
		forced := arch32
		if forced && !h.free() {
			return nil, fmt.Errorf("%w: a 32-bit architecture's program tests the high word of argument %d, which no rule of it can", ErrNotRepresentable, i)
		}
		if forced {
			h = wcons{lo: 0, hi: 0, km: max32, kv: 0}
		}
		regs, err := wordRegions(h, lf.w[lo])
		if err != nil {
			return nil, err
		}
		if forced {
			for j := range regs {
				if regs[j].hi == max32 {
					regs[j].hi = max64
				}
			}
		}
		if len(regs) == 0 {
			return nil, nil
		}
		if len(regs) == 1 && regs[0].key() == fullReg().key() {
			for j := range boxes {
				boxes[j].regs[i] = fullReg()
			}
			continue
		}
		var next []box
		for _, b := range boxes {
			for _, r := range regs {
				nb := b
				nb.regs[i] = r
				next = append(next, nb)
			}
		}
		boxes = next
		if len(boxes) > maxRegions {
			return nil, fmt.Errorf("%w: too many argument regions", ErrNotRepresentable)
		}
	}
	return boxes, nil
}

// mergeBoxes joins boxes of equal action that differ in one argument whose
// intervals touch, until nothing changes.
func mergeBoxes(boxes []box) []box {
	for {
		merged := false
		for i := 0; i < len(boxes); i++ {
			for j := i + 1; j < len(boxes); {
				if boxes[i].act == boxes[j].act && mergeInto(&boxes[i], &boxes[j]) {
					boxes = slices.Delete(boxes, j, j+1)
					merged = true
					continue
				}
				j++
			}
		}
		if !merged {
			return boxes
		}
	}
}

func regEqual(a, b argReg) bool {
	return a.lo == b.lo && a.hi == b.hi && a.me == b.me && slices.Equal(a.ne, b.ne)
}

// mergeInto joins b into a if they differ in one argument only and the
// intervals there touch.
func mergeInto(a, b *box) bool {
	diff := -1
	for k := 0; k < 6; k++ {
		if !regEqual(a.regs[k], b.regs[k]) {
			if diff >= 0 {
				return false
			}
			diff = k
		}
	}
	if diff < 0 {
		return false
	}
	x, y := a.regs[diff], b.regs[diff]
	if x.me != y.me || len(x.ne) != 0 || len(y.ne) != 0 {
		return false
	}
	if x.lo > y.lo {
		x, y = y, x
	}
	if y.lo > x.hi && y.lo-x.hi > 1 {
		return false
	}
	x.hi = max(x.hi, y.hi)
	a.regs[diff] = x
	return true
}

// boxRules renders boxes as rules, combining the conditions of all arguments.
func boxRules(boxes []box) []Rule {
	var out []Rule
	for _, b := range boxes {
		r := Rule{Action: Action(b.act)}
		for i, reg := range b.regs {
			if reg.key() == fullReg().key() {
				continue
			}
			r.Conds = append(r.Conds, regConds(uint8(i), reg)...)
		}
		out = append(out, r)
	}
	return out
}

func ruleKey(r Rule) string {
	return fmt.Sprintf("%x%v", uint32(r.Action), r.Conds)
}
