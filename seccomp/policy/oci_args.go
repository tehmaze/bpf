package policy

import (
	"fmt"
	"slices"
	"sort"

	"github.com/tehmaze/bpf/seccomp"
)

// maxEnumerated bounds the values an unrepresentable condition is spelled
// out as.
const maxEnumerated = 64

// libseccompSafe returns p with the rules that libseccomp would refuse
// rewritten, or an error wrapping seccomp.ErrNotRepresentable when one cannot
// be.
//
// libseccomp, which every OCI runtime hands the profile to, takes one
// comparison per argument in a rule (seccomp_rule_add returns EINVAL for two,
// and runc then fails the container). A rule of the policy has as many as the
// operators need: NotEqual with several values, and InRange with two bounds.
// The same verdicts are written as alternative rules:
//
//   - the values v1 < ... < vk of a NotEqual are the arguments below v1, above
//     vk and equal to one of the values in between, as systemd writes
//     RestrictAddressFamilies=;
//   - a range of at most 64 values is those values one by one.
func libseccompSafe(p *seccomp.Policy) (*seccomp.Policy, error) {
	out := *p
	out.Rules = nil

	for i, r := range p.Rules {
		alts, err := splitRepeated(r, p.Arches)
		if err != nil {
			return nil, fmt.Errorf("rule %d (%s): %w", i, r.Syscall, err)
		}

		for _, conds := range alts {
			nr := r
			nr.Conds = conds
			out.Rules = append(out.Rules, nr)
		}
	}

	if err := checkOverlap(&out); err != nil {
		return nil, err
	}

	return &out, nil
}

// checkOverlap fails for two rules that can match the same call and have
// different actions. A runtime hands the profile to libseccomp, which does not
// pick the most restrictive of overlapping rules the way a policy does (it
// puts the rule with more comparisons first, among other things), so the
// profile would not mean what the policy says. Rules that cannot match the
// same call are fine: other architectures, or conditions that exclude each
// other.
func checkOverlap(p *seccomp.Policy) error {
	byCall := map[string][]int{}

	for i, r := range p.Rules {
		byCall[r.Syscall] = append(byCall[r.Syscall], i)
	}

	for call, idx := range byCall {
		for x, i := range idx {
			for _, j := range idx[x+1:] {
				a, b := p.Rules[i], p.Rules[j]
				if a.Action == b.Action || !sharedArch(p, a, b) || disjoint(a.Conds, b.Conds) {
					continue
				}

				return fmt.Errorf("%w: two rules for %s can match the same call with the actions %v and %v, and libseccomp does not choose the most restrictive of them as the policy does; make their conditions exclude each other, or give them one action",
					seccomp.ErrNotRepresentable, call, a.Action, b.Action)
			}
		}
	}

	return nil
}

func sharedArch(p *seccomp.Policy, a, b seccomp.Rule) bool {
	as, bs := a.Arches, b.Arches
	if len(as) == 0 {
		as = p.Arches
	}

	if len(bs) == 0 {
		bs = p.Arches
	}

	return slices.ContainsFunc(as, func(x seccomp.Arch) bool { return slices.Contains(bs, x) })
}

// disjoint reports whether no argument vector satisfies both lists of
// conditions, as far as it can tell: some argument has conditions of both
// that exclude each other.
func disjoint(a, b []seccomp.Cond) bool {
	for _, x := range a {
		for _, y := range b {
			if x.Arg == y.Arg && excludes(x, y) {
				return true
			}
		}
	}

	return false
}

// excludes reports whether no value satisfies both conditions.
func excludes(x, y seccomp.Cond) bool {
	if x.Width != y.Width {
		return false
	}

	// Equal against anything: test the value.
	if y.Op == seccomp.OpEqual {
		x, y = y, x
	}

	if x.Op == seccomp.OpEqual {
		return !holds(y, x.Value)
	}

	if x.Op == seccomp.OpMaskedEqual && y.Op == seccomp.OpMaskedEqual {
		return (x.ValueTwo^y.ValueTwo)&x.Value&y.Value != 0
	}

	// Two orderings: a ceiling below a floor.
	ceiling := func(c seccomp.Cond) (uint64, bool) {
		switch c.Op {
		case seccomp.OpLessThan:
			return c.Value - 1, c.Value > 0
		case seccomp.OpLessEqual:
			return c.Value, true
		}

		return 0, false
	}

	floor := func(c seccomp.Cond) (uint64, bool) {
		switch c.Op {
		case seccomp.OpGreaterThan:
			return c.Value + 1, c.Value != ^uint64(0)
		case seccomp.OpGreaterEqual:
			return c.Value, true
		}

		return 0, false
	}

	if hi, ok := ceiling(x); ok {
		if lo, ok := floor(y); ok && lo > hi {
			return true
		}
	}

	if hi, ok := ceiling(y); ok {
		if lo, ok := floor(x); ok && lo > hi {
			return true
		}
	}

	return false
}

// holds reports whether the value satisfies the condition.
func holds(c seccomp.Cond, v uint64) bool {
	if c.Width == 32 {
		v = uint64(uint32(v))
		c.Value = uint64(uint32(c.Value))
	}

	switch c.Op {
	case seccomp.OpEqual:
		return v == c.Value
	case seccomp.OpNotEqual:
		return v != c.Value
	case seccomp.OpLessThan:
		return v < c.Value
	case seccomp.OpLessEqual:
		return v <= c.Value
	case seccomp.OpGreaterThan:
		return v > c.Value
	case seccomp.OpGreaterEqual:
		return v >= c.Value
	case seccomp.OpMaskedEqual:
		return v&c.Value == c.ValueTwo&c.Value
	}

	return true
}

// splitRepeated returns the alternative condition lists that stand for the
// conditions of r with one comparison per argument.
func splitRepeated(r seccomp.Rule, arches []seccomp.Arch) ([][]seccomp.Cond, error) {
	byArg := map[uint8][]seccomp.Cond{}

	var order []uint8

	for _, c := range r.Conds {
		if _, ok := byArg[c.Arg]; !ok {
			order = append(order, c.Arg)
		}

		byArg[c.Arg] = append(byArg[c.Arg], c)
	}

	alts := [][]seccomp.Cond{nil}

	for _, arg := range order {
		conds := byArg[arg]

		var options [][]seccomp.Cond // the ways to say what the conds say, one comparison each

		if len(conds) == 1 {
			options = [][]seccomp.Cond{conds}
		} else {
			var err error

			if options, err = rewriteArg(conds, rule32(r, arches)); err != nil {
				return nil, err
			}
		}

		next := make([][]seccomp.Cond, 0, len(alts)*len(options))

		for _, a := range alts {
			for _, o := range options {
				next = append(next, append(slices.Clone(a), o...))
			}
		}

		if len(next) > maxAlternatives {
			return nil, fmt.Errorf("%w: more than %d rules once the repeated comparisons are spelled out", seccomp.ErrNotRepresentable, maxAlternatives)
		}

		alts = next
	}

	return alts, nil
}

// rule32 says whether a rule only ever compares the low 32 bits.
func rule32(r seccomp.Rule, arches []seccomp.Arch) bool {
	for _, c := range r.Conds {
		if c.Width == 32 {
			return true
		}
	}

	as := arches
	if len(r.Arches) > 0 {
		as = r.Arches
	}

	return len(as) > 0 && !slices.ContainsFunc(as, func(a seccomp.Arch) bool { return !is32bit(a) })
}

// rewriteArg turns several comparisons of one argument into alternatives of
// one comparison each.
func rewriteArg(conds []seccomp.Cond, narrow bool) ([][]seccomp.Cond, error) {
	unrepresentable := func(format string, args ...any) error {
		return fmt.Errorf("%w: libseccomp takes one comparison of an argument per rule, and %s", seccomp.ErrNotRepresentable, fmt.Sprintf(format, args...))
	}

	max := ^uint64(0)
	if narrow {
		max = 1<<32 - 1
	}

	width := conds[0].Width

	// NotEqual values only.
	if !slices.ContainsFunc(conds, func(c seccomp.Cond) bool { return c.Op != seccomp.OpNotEqual || c.Width != width }) {
		vals := make([]uint64, 0, len(conds))
		for _, c := range conds {
			vals = append(vals, c.Value)
		}

		sort.Slice(vals, func(i, j int) bool { return vals[i] < vals[j] })
		vals = slices.Compact(vals)

		mk := func(op seccomp.Op, v uint64) []seccomp.Cond {
			return []seccomp.Cond{{Arg: conds[0].Arg, Op: op, Value: v, Width: width}}
		}

		var out [][]seccomp.Cond

		if vals[0] > 0 {
			out = append(out, mk(seccomp.OpLessThan, vals[0]))
		}

		for i := 0; i+1 < len(vals); i++ {
			lo, hi := vals[i]+1, vals[i+1]-1
			if lo > hi {
				continue
			}

			if hi-lo >= maxEnumerated {
				return nil, unrepresentable("the values %#x and %#x of NotEqual are too far apart to spell out the arguments between them", vals[i], vals[i+1])
			}

			for v := lo; ; v++ {
				out = append(out, mk(seccomp.OpEqual, v))

				if v == hi {
					break
				}
			}
		}

		if last := vals[len(vals)-1]; last < max {
			out = append(out, mk(seccomp.OpGreaterThan, last))
		}

		return out, nil
	}

	// A range: a lower and an upper bound.
	if len(conds) == 2 && conds[0].Width == conds[1].Width {
		lo, hi := conds[0], conds[1]
		if lo.Op != seccomp.OpGreaterEqual {
			lo, hi = hi, lo
		}

		if lo.Op == seccomp.OpGreaterEqual && hi.Op == seccomp.OpLessEqual {
			if hi.Value < lo.Value || hi.Value-lo.Value >= maxEnumerated {
				return nil, unrepresentable("the range %#x to %#x is too wide to spell out", lo.Value, hi.Value)
			}

			var out [][]seccomp.Cond

			for v := lo.Value; ; v++ {
				out = append(out, []seccomp.Cond{{Arg: lo.Arg, Op: seccomp.OpEqual, Value: v, Width: lo.Width}})

				if v == hi.Value {
					break
				}
			}

			return out, nil
		}
	}

	return nil, unrepresentable("a rule tests argument %d more than once in a way that cannot be split", conds[0].Arg)
}
