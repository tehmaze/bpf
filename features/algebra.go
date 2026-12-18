package features

import (
	"slices"
	"strings"

	"github.com/tehmaze/bpf/ebpf/progs"
)

// effective is the state a query for a key answers, with the fallback of the
// per-program-type categories to the global ones.
func (s *Set) effective(k key) State {
	switch k.cat {
	case catHelperProg:
		return s.ProgramHelper(progs.Type(k.sub), int32(k.id))
	case catAttachProg:
		return s.AttachType(progs.Type(k.sub), progs.AttachType(k.id))
	}
	return s.state(k)
}

// combine is the rule of [Intersect]: Absent if either is Absent, else
// Unknown if either is Unknown, else Present.
func combine(a, b State) State {
	switch {
	case a == Absent || b == Absent:
		return Absent
	case a == Unknown || b == Unknown:
		return Unknown
	}
	return Present
}

// Intersect returns the set that answers "runs on all of these kernels": a
// feature is [Absent] if any set says so, else [Unknown] if any set says so
// (or has no information), else [Present]. A limit is the smallest of the
// limits, and [Unknown] unless every set knows it. A nil set, the latest
// kernel with no restrictions, changes nothing, so the intersection of no
// sets, or of nil sets only, is nil.
//
// The result is not a mainline set and has no kernel version or release.
func Intersect(sets ...*Set) *Set {
	var in []*Set
	for _, s := range sets {
		if s != nil {
			in = append(in, s)
		}
	}
	switch len(in) {
	case 0:
		return nil
	case 1:
		return in[0]
	}
	b := NewBuilder(intersectName(in))
	keys := map[key]struct{}{}
	for _, s := range in {
		for k := range s.states {
			keys[k] = struct{}{}
		}
	}
	for k := range keys {
		st := Present
		for _, s := range in {
			st = combine(st, s.effective(k))
		}
		b.set(k, st)
	}
	for l := Limit(0); l < numLimits; l++ {
		var lowest uint64
		for i, s := range in {
			v, st := s.Limit(l)
			if st != Present {
				lowest = 0
				break
			}
			if i == 0 || v < lowest {
				lowest = v
			}
		}
		b.SetLimit(l, lowest)
	}
	return b.Set()
}

func intersectName(in []*Set) string {
	names := make([]string, len(in))
	for i, s := range in {
		names[i] = s.name
	}
	return strings.Join(names, "&")
}

// A Difference is a feature that two sets answer differently.
type Difference struct {
	// Key names the feature as "category:name": "isa:may_goto",
	// "helper:xdp:redirect_map", "syscall:x86_64:clone3", "limit:tail_calls".
	Key string

	// A and B are the states in the receiver and in the argument of Diff.
	A, B State

	// AValue and BValue are the values of a limit, zero for the other
	// features and for a limit that is [Unknown].
	AValue, BValue uint64
}

// Diff returns the features that s and o answer differently, sorted by
// category and ID. It compares what a query answers, so a set that falls back
// to a global answer equals one that records it. The nil set answers
// [Present] to everything, and the limits of the latest kernel.
func (s *Set) Diff(o *Set) []Difference {
	keys := map[key]struct{}{}
	for _, x := range []*Set{s, o} {
		if x != nil {
			for k := range x.states {
				keys[k] = struct{}{}
			}
		}
	}
	sorted := make([]key, 0, len(keys))
	for k := range keys {
		sorted = append(sorted, k)
	}
	slices.SortFunc(sorted, key.compare)
	var out []Difference
	for _, k := range sorted {
		if a, b := s.effective(k), o.effective(k); a != b {
			out = append(out, Difference{Key: k.String(), A: a, B: b})
		}
	}
	for l := Limit(0); l < numLimits; l++ {
		av, ast := s.Limit(l)
		bv, bst := o.Limit(l)
		if av != bv || ast != bst {
			out = append(out, Difference{Key: "limit:" + l.String(), A: ast, B: bst, AValue: av, BValue: bv})
		}
	}
	return out
}
