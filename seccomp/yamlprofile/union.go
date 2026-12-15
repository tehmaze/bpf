package yamlprofile

import (
	"fmt"
	"slices"

	"github.com/tehmaze/bpf/seccomp"
)

// union merges the rules of a base profile with those of the profile that
// extends it the way the Security Profiles Operator does: the result
// permits a call wherever either side does, so where a rule of one side
// overlaps a rule of the other for the same system call, the less
// restrictive action decides.
//
// A [seccomp.Policy] resolves overlapping rules the other way, by the most
// restrictive action, so a rule is cut down to the calls that no
// less-restrictive rule of the other side matches: the carving of
// [minus], the same that [ParseGoSeccomp] uses for first-match policies.
// Rules of one side keep the policy's own most-restrictive reading among
// themselves. A call that only one side names is left as it is.
//
// The operator's merger (sigs.k8s.io/security-profiles-merger) is exact
// where the clauses of a call have one of a few simple shapes, and reads
// every other call as one unconditional clause with the least restrictive
// of its actions. This function treats every call pointwise instead, which
// is the same for the simple shapes and never more permissive than the
// merger otherwise.
func union(base, own []seccomp.Rule) ([]seccomp.Rule, error) {
	byName := func(rules []seccomp.Rule) map[string][]seccomp.Rule {
		m := map[string][]seccomp.Rule{}
		for _, r := range rules {
			m[r.Syscall] = append(m[r.Syscall], r)
		}
		return m
	}
	b, o := byName(base), byName(own)
	var out []seccomp.Rule
	carve := func(side []seccomp.Rule, other map[string][]seccomp.Rule) error {
		for _, r := range side {
			fired := dnf{slices.Clone(r.Conds)}
			for _, x := range other[r.Syscall] {
				// x permits more than r where r is more restrictive.
				if seccomp.MoreRestrictive(x.Action, r.Action) > 0 {
					var err error
					if fired, err = minus(fired, dnf{x.Conds}); err != nil {
						return fmt.Errorf("%w: merging %s: %w", ErrTooComplex, r.Syscall, err)
					}
				}
			}
			for _, conj := range fired {
				out = append(out, seccomp.Rule{Syscall: r.Syscall, Action: r.Action, Conds: slices.Clone(conj)})
			}
		}
		return nil
	}
	if err := carve(base, o); err != nil {
		return nil, err
	}
	if err := carve(own, b); err != nil {
		return nil, err
	}
	return out, nil
}
