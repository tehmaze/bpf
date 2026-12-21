package seccomp

import (
	"encoding/binary"
	"fmt"
	"math/bits"
	"slices"
)

// libseccomp, and so every OCI runtime, does not settle overlapping rules
// the way a Policy does. A Policy takes the most restrictive action of all
// the rules that match a call. libseccomp keeps an unconditional rule over
// conditional ones of the same system call whatever their actions, refuses
// two rules with the same conditions and different actions, and otherwise
// tries the conditional rules in the order of its rule tree. MarshalOCI
// therefore writes rules that never overlap when their actions differ: each
// rule loses the calls that a more restrictive rule of the same system call
// already decides. The sets of argument values below make that exact.

// maxOCICubes bounds the size of one argument's value set, and maxOCIRules
// the entries one rule may be rewritten into, before MarshalOCI gives up with
// ErrNotRepresentable. Overlaps that only differ in the high bits of an
// argument (a 64-bit "!= 16" against a 32-bit "== 40") take hundreds of
// entries to write exactly; a profile that size is no longer what anyone
// would read or review.
const (
	maxOCICubes = 256
	maxOCIRules = 64
)

// cube is the set of 64-bit values x with x&m == v (v has no bits outside
// m). A slice of cubes is their union; the cubes may overlap.
type cube struct{ m, v uint64 }

type cubes []cube

var fullSet = cubes{{}}

func (c cube) and(d cube) (cube, bool) {
	if (c.v^d.v)&c.m&d.m != 0 {
		return cube{}, false
	}
	return cube{c.m | d.m, c.v | d.v}, true
}

// minus returns c without d as cubes that may overlap: one per bit that d
// fixes and c leaves free, with that bit set against d.
func (c cube) minus(d cube) cubes {
	if _, ok := c.and(d); !ok {
		return cubes{c}
	}
	var out cubes
	free := d.m &^ c.m
	for free != 0 {
		b := uint64(1) << bits.TrailingZeros64(free)
		free &^= b
		out = append(out, cube{c.m | b, c.v | (^d.v & b)})
	}
	return out
}

// subset reports whether c lies within d.
func (c cube) subset(d cube) bool { return d.m&^c.m == 0 && c.v&d.m == d.v }

// reduce drops the cubes that another cube of s contains. A result longer
// than maxOCICubes comes back as nil, false.
func (s cubes) reduce() (cubes, bool) {
	if len(s) > maxOCICubes*4 {
		return nil, false
	}
	out := s[:0:0]
	for i, c := range s {
		inside := false
		for j, d := range s {
			if i != j && c.subset(d) && (c != d || j < i) {
				inside = true
				break
			}
		}
		if !inside {
			out = append(out, c)
		}
	}
	return out, len(out) <= maxOCICubes
}

func (s cubes) and(t cubes) (cubes, bool) {
	var out cubes
	for _, c := range s {
		for _, d := range t {
			if x, ok := c.and(d); ok {
				out = append(out, x)
			}
		}
		if len(out) > maxOCICubes*4 {
			return nil, false
		}
	}
	return out.reduce()
}

func (s cubes) minus(t cubes) (cubes, bool) {
	out := slices.Clone(s)
	for _, d := range t {
		var next cubes
		for _, c := range out {
			next = append(next, c.minus(d)...)
			if len(next) > maxOCICubes*4 {
				return nil, false
			}
		}
		var ok bool
		if out, ok = next.reduce(); !ok {
			return nil, false
		}
	}
	return out, true
}

// within reports whether s lies within t; a set too large to tell does not.
func (s cubes) within(t cubes) bool {
	r, ok := s.minus(t)
	return ok && len(r) == 0
}

func (s cubes) equal(t cubes) bool { return s.within(t) && t.within(s) }

// mustMinus is minus for the small fixed sets of condSet, which never
// exceed the limit.
func (s cubes) mustMinus(t cubes) cubes {
	r, _ := s.minus(t)
	return r
}

// lessThan is [0, v).
func lessThan(v uint64) cubes {
	var out cubes
	for b := 63; b >= 0; b-- {
		if v&(1<<b) != 0 {
			hi := ^uint64(0) << b // bits b and up
			out = append(out, cube{hi, v & (hi << 1)})
		}
	}
	return out
}

// condSet is the set of values for which c holds, over all 64 bits.
func condSet(c Cond) cubes {
	point := cubes{{^uint64(0), c.Value}}
	switch c.Op {
	case OpEqual:
		return point
	case OpNotEqual:
		return fullSet.mustMinus(point) // one cube per bit
	case OpLessThan:
		return lessThan(c.Value)
	case OpLessEqual:
		return append(lessThan(c.Value), point...)
	case OpGreaterEqual:
		return fullSet.mustMinus(lessThan(c.Value))
	case OpGreaterThan:
		return fullSet.mustMinus(append(lessThan(c.Value), point...))
	case OpMaskedEqual:
		return cubes{{c.Value, c.ValueTwo & c.Value}}
	}
	return nil
}

// narrowSet is condSet for an ABI that compares only the low 32 bits of an
// argument, given the condition as normConds narrows it.
func narrowSet(c Cond) cubes {
	s, _ := condSet(c).and(cubes{{0xffffffff00000000, 0}})
	for i := range s {
		s[i].m &= 1<<32 - 1
	}
	return s
}

// argBox is the set of argument vectors a rule matches: for each argument
// index with conditions, its set of values; an absent index is unrestricted.
type argBox map[uint8]cubes

func boxOf(conds []Cond, set func(Cond) cubes) (argBox, bool) {
	b := argBox{}
	for _, c := range conds {
		if s, ok := b[c.Arg]; ok {
			if b[c.Arg], ok = s.and(set(c)); !ok {
				return nil, false
			}
		} else {
			b[c.Arg] = set(c)
		}
	}
	return b, true
}

func (b argBox) get(a uint8) cubes {
	if s, ok := b[a]; ok {
		return s
	}
	return fullSet
}

func (b argBox) overlaps(o argBox) bool {
	for a, s := range b {
		if x, ok := s.and(o.get(a)); ok && len(x) == 0 {
			return false
		}
	}
	for _, s := range o {
		if len(s) == 0 {
			return false
		}
	}
	return true
}

func (b argBox) clone() argBox {
	c := make(argBox, len(b))
	for a, s := range b {
		c[a] = s
	}
	return c
}

// minus returns b without o, as boxes that may overlap: for each argument
// o tests, b with that argument kept out of o's values.
func (b argBox) minus(o argBox) ([]argBox, error) {
	if !b.overlaps(o) {
		return []argBox{b}, nil
	}
	args := make([]uint8, 0, len(o))
	for a := range o {
		args = append(args, a)
	}
	slices.Sort(args)
	var out []argBox
	for _, a := range args {
		rest, ok := b.get(a).minus(o[a])
		if !ok {
			return nil, fmt.Errorf("%w: rewriting overlapping rules needs more than %d value ranges for an argument", ErrNotRepresentable, maxOCICubes)
		}
		if len(rest) > 0 {
			piece := b.clone()
			piece[a] = rest
			out = append(out, piece)
		}
	}
	return out, nil
}

// condsOf returns the condition lists whose union is s for argument a: none
// for every value, one condition where one OCI operator says it, else the
// shorter of a list of value ranges and a list of bit patterns.
func condsOf(a uint8, s cubes) [][]Cond {
	if s.equal(fullSet) {
		return [][]Cond{nil}
	}
	one := func(c Cond) [][]Cond { return [][]Cond{{c}} }
	if comp, ok := fullSet.minus(s); ok && len(comp) == 1 && comp[0].m == ^uint64(0) {
		return one(Cond{Arg: a, Op: OpNotEqual, Value: comp[0].v})
	}
	var patterns [][]Cond
	for _, c := range s {
		patterns = append(patterns, []Cond{cubeCond(a, c)})
	}
	best := patterns
	if ivs, ok := intervalsOf(s); ok {
		if r := rangeConds(a, ivs); len(r) < len(best) {
			best = r
		}
	}
	return best
}

func cubeCond(a uint8, c cube) Cond {
	if c.m == ^uint64(0) {
		return Cond{Arg: a, Op: OpEqual, Value: c.v}
	}
	return Cond{Arg: a, Op: OpMaskedEqual, Value: c.m, ValueTwo: c.v}
}

// valueRange is the values lo to hi, both included.
type valueRange struct{ lo, hi uint64 }

// contains reports whether x is in c.
func (c cube) contains(x uint64) bool { return x&c.m == c.v }

// next returns the smallest value of c that is at least lo.
func (c cube) next(lo uint64) (uint64, bool) {
	if c.contains(lo) {
		return lo, true
	}
	// The answer agrees with lo above some bit i, has bit i set where lo has
	// it clear, and is as small as c allows below i; the lowest such i wins.
	for i := range 64 {
		bit := uint64(1) << i
		if lo&bit != 0 || (c.m&bit != 0 && c.v&bit == 0) {
			continue
		}
		x := lo&^(bit|(bit-1)) | bit | c.v&(bit-1)
		if c.contains(x) {
			return x, true
		}
	}
	return 0, false
}

// intervalsOf returns s as sorted, disjoint intervals, or false if that
// takes more than maxOCIRules of them.
func intervalsOf(s cubes) ([]valueRange, bool) {
	var out []valueRange
	pos := uint64(0)
	for {
		lo, found := ^uint64(0), false
		for _, c := range s {
			if x, ok := c.next(pos); ok && (!found || x < lo) {
				lo, found = x, true
			}
		}
		if !found {
			return out, true
		}
		// Extend the run while some cube holds the value after it.
		hi := lo
		for steps := 0; ; steps++ {
			if steps > 4*maxOCIRules {
				return nil, false
			}
			end := hi
			for _, c := range s {
				if c.contains(hi) {
					low := ^uint64(0) // the free bits below c's lowest fixed bit
					if c.m != 0 {
						low = c.m&-c.m - 1
					}
					end = max(end, hi|low)
				}
			}
			if end == ^uint64(0) {
				return append(out, valueRange{lo, end}), true
			}
			inside := false
			for _, c := range s {
				if c.contains(end + 1) {
					inside = true
					break
				}
			}
			if !inside {
				hi = end
				break
			}
			hi = end + 1
		}
		if out = append(out, valueRange{lo, hi}); len(out) > maxOCIRules {
			return nil, false
		}
		pos = hi + 1
	}
}

// rangeConds writes each valueRange as one condition where an operator says
// it, else as aligned blocks of values.
func rangeConds(a uint8, ivs []valueRange) [][]Cond {
	var out [][]Cond
	for _, iv := range ivs {
		switch {
		case iv.lo == iv.hi:
			out = append(out, []Cond{{Arg: a, Op: OpEqual, Value: iv.lo}})
		case iv.lo == 0:
			out = append(out, []Cond{{Arg: a, Op: OpLessEqual, Value: iv.hi}})
		case iv.hi == ^uint64(0):
			out = append(out, []Cond{{Arg: a, Op: OpGreaterEqual, Value: iv.lo}})
		default:
			for lo := iv.lo; ; {
				size := uint64(1) << bits.TrailingZeros64(lo) // the largest aligned block at lo
				for lo+size-1 > iv.hi || lo+size-1 < lo {
					size >>= 1
				}
				out = append(out, []Cond{cubeCond(a, cube{^(size - 1), lo})})
				if lo+size-1 == iv.hi {
					break
				}
				lo += size
			}
		}
	}
	return out
}

// condLists expands b into condition lists, one OCI entry each.
func (b argBox) condLists() [][]Cond {
	args := make([]uint8, 0, len(b))
	for a := range b {
		args = append(args, a)
	}
	slices.Sort(args)
	out := [][]Cond{nil}
	for _, a := range args {
		alts := condsOf(a, b[a])
		var next [][]Cond
		for _, prefix := range out {
			for _, alt := range alts {
				next = append(next, append(slices.Clone(prefix), alt...))
			}
		}
		out = next
	}
	return out
}

// disjointRules rewrites rules (with conditions in their OCI form) so that
// no two rules of one system call with different actions match the same
// call, and reports whether it changed anything. Rules no stricter rule
// overlaps are kept as they are.
func disjointRules(rules []Rule) ([]Rule, bool, error) {
	byName := map[string][]int{}
	var names []string
	for i, r := range rules {
		if _, ok := byName[r.Syscall]; !ok {
			names = append(names, r.Syscall)
		}
		byName[r.Syscall] = append(byName[r.Syscall], i)
	}
	changed := false
	var out []Rule
	for _, name := range names {
		idx := byName[name]
		boxes := make([]argBox, len(idx))
		for j, i := range idx {
			var ok bool
			if boxes[j], ok = boxOf(rules[i].Conds, condSet); !ok {
				return nil, false, fmt.Errorf("%w: %s: the conditions of a rule are too complex to compare", ErrNotRepresentable, name)
			}
		}
		for j, i := range idx {
			r := rules[i]
			pieces := []argBox{boxes[j]}
			touched := false
			for k, h := range idx {
				if moreRestrictive(rules[h].Action, r.Action) >= 0 {
					continue
				}
				var next []argBox
				for _, p := range pieces {
					if !p.overlaps(boxes[k]) {
						next = append(next, p)
						continue
					}
					touched = true
					rest, err := p.minus(boxes[k])
					if err != nil {
						return nil, false, fmt.Errorf("%s: %w", name, err)
					}
					next = append(next, rest...)
				}
				pieces = next
			}
			if !touched {
				out = append(out, r)
				continue
			}
			changed = true
			count := 0
			for _, p := range pieces {
				for _, conds := range p.condLists() {
					out = append(out, Rule{Syscall: r.Syscall, Action: r.Action, Conds: conds, Arches: r.Arches})
					if count++; count > maxOCIRules {
						return nil, false, fmt.Errorf("%w: %s: the %v rule overlaps more restrictive rules in a way that takes more than %d OCI entries to write exactly", ErrNotRepresentable, name, r.Action, maxOCIRules)
					}
				}
			}
		}
	}
	return out, changed, nil
}

// checkOCIOverlap fails with ErrNotRepresentable when two rules with
// different actions still meet on one system call of an architecture of the
// policy, as libseccomp builds it: with the conditions cut to 32 bits on a
// 32-bit ABI, and on i386 with the socketcall and ipc calls folded into
// their multiplexer. libseccomp would settle such an overlap differently
// from the Policy.
func checkOCIOverlap(arches []Arch, rules []Rule) error {
	type entry struct {
		rule int
		box  argBox
	}
	for _, a := range arches {
		set := condSet
		if is32bit(a) {
			set = narrowSet
		}
		byNr := map[uint32][]entry{}
		for i, r := range rules {
			for _, t := range ruleTargets(a, r, nil) {
				b, ok := boxOf(t.conds, set)
				if !ok {
					return fmt.Errorf("%w: on %s, the conditions of the rule for %s are too complex to compare", ErrNotRepresentable, a, r.Syscall)
				}
				byNr[t.nr] = append(byNr[t.nr], entry{i, b})
			}
		}
		nrs := make([]uint32, 0, len(byNr))
		for nr := range byNr {
			nrs = append(nrs, nr)
		}
		slices.Sort(nrs)
		for _, nr := range nrs {
			es := byNr[nr]
			for x := range es {
				for y := x + 1; y < len(es); y++ {
					rx, ry := rules[es[x].rule], rules[es[y].rule]
					if rx.Action != ry.Action && es[x].box.overlaps(es[y].box) {
						return fmt.Errorf("%w: on %s, the rules for %s (%v) and %s (%v) both match some calls of system call %d, and libseccomp would not pick the more restrictive action",
							ErrNotRepresentable, a, rx.Syscall, rx.Action, ry.Syscall, ry.Action, nr)
					}
				}
			}
		}
	}
	return nil
}

// checkRewrite proves that the rewritten rules mean what p's rules mean, by
// comparing the compiled programs. A rewrite it cannot prove, because the
// program grows past the kernel's limit or the comparison past its budget,
// is refused too.
func checkRewrite(p *Policy, rules []Rule) error {
	q := *p
	q.Rules = rules
	opts := CompileOptions{ByteOrder: binary.LittleEndian, Multiplexed: MultiplexLibseccomp}
	a, err := p.CompileWith(opts)
	if err != nil {
		return err
	}
	b, err := q.CompileWith(opts)
	if err != nil {
		return fmt.Errorf("%w: the rules overlap, and without the overlap they do not compile: %w", ErrNotRepresentable, err)
	}
	eq, w, err := Equivalent(a, b)
	if err != nil {
		return fmt.Errorf("%w: the rules overlap, and the rewrite without the overlap could not be checked: %w", ErrNotRepresentable, err)
	}
	if !eq {
		return fmt.Errorf("%w: the rules overlap in a way the rewrite does not preserve (arch %#x, nr %d, args %#x)", ErrNotRepresentable, w.Arch, w.NR, w.Args)
	}
	return nil
}
