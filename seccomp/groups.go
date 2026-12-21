package seccomp

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// ErrUnknownGroup is wrapped by the errors for a [Rule.Syscall] or an
// [ExpandGroup] argument that starts with "@" and names no system call group.
var ErrUnknownGroup = errors.New("seccomp: unknown system call group")

// builtinGroup is one group of zgroups.go.
type builtinGroup struct {
	name     string
	syscalls []string
}

// systemdGroupPrefix starts the name of a group of systemd, after the "@".
const systemdGroupPrefix = "systemd:"

// callPrefix starts the name of a call family, after the "@".
const callPrefix = "call:"

// Groups lists the names of the built-in system call groups, with the "@" and
// sorted, as [Rule.Syscall] takes them. The groups of systemd are listed by
// [SystemdGroups].
func Groups() []string {
	out := make([]string, len(builtinGroups))
	for i, g := range builtinGroups {
		out[i] = "@" + g.name
	}

	return out
}

// Families lists the names of the call families, with the "@call:" and
// sorted, as [Rule.Syscall] takes them: one call under all its names, such as
// "@call:mkdir" for mkdir and mkdirat. A rule on a family takes no conditions,
// because the forms of a call do not share an argument layout.
func Families() []string {
	out := make([]string, len(builtinFamilies))
	for i, g := range builtinFamilies {
		out[i] = "@" + callPrefix + g.name
	}

	return out
}

// ExpandGroup returns the system call names of a group or call family, such as
// "@fd", "@call:mkdir" or "@systemd:basic-io", with nested groups expanded, sorted and without
// duplicates. The names of every architecture are included: a name an
// architecture does not have is skipped there when the group is used in a
// [Rule]. The groups of systemd are those of the newest release this package
// knows; see [SystemdGroup] for another one.
//
// An unknown group is an error wrapping [ErrUnknownGroup].
func ExpandGroup(name string) ([]string, error) {
	rest, ok := strings.CutPrefix(name, "@")
	if !ok || rest == "" {
		return nil, fmt.Errorf("%w: %q", ErrUnknownGroup, name)
	}

	if strings.HasPrefix(rest, systemdGroupPrefix) {
		names, err := SystemdGroup(0, "@"+strings.TrimPrefix(rest, systemdGroupPrefix))
		if err != nil {
			return nil, fmt.Errorf("%w: %q", ErrUnknownGroup, name)
		}

		return names, nil
	}

	table := builtinGroups
	if fam, isCall := strings.CutPrefix(rest, callPrefix); isCall {
		table, rest = builtinFamilies, fam
	}

	i, ok := slices.BinarySearchFunc(table, rest, func(g builtinGroup, n string) int {
		return strings.Compare(g.name, n)
	})
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownGroup, name)
	}

	return slices.Clone(table[i].syscalls), nil
}

// isFamily reports whether name is a call family, such as "@call:mkdir".
func isFamily(name string) bool { return strings.HasPrefix(name, "@"+callPrefix) }

// groupMap relates the rules of an expanded policy to the rules it was
// expanded from.
type groupMap struct {
	// orig is the index in the original policy of each rule.
	orig []int

	// src is the Syscall of the original rule, for the rules that came from
	// a group, and empty for the others.
	src []string
}

// origIndex returns the index in [Policy.Rules] of the policy the rule i of p
// was expanded from; for a policy that is not expanded, i.
func (p *Policy) origIndex(i int) int {
	if p.groups == nil {
		return i
	}

	return p.groups.orig[i]
}

// fromGroup reports whether rule i of p is a member of a group rule.
func (p *Policy) fromGroup(i int) bool {
	return p.groups != nil && p.groups.src[i] != ""
}

// ruleLabel names rule i of p for messages: its index in the original policy
// and its system call, with the group it came from.
func (p *Policy) ruleLabel(i int) string {
	if p.fromGroup(i) {
		return fmt.Sprintf("rule %d (%s: %s)", p.groups.orig[i], p.groups.src[i], p.Rules[i].Syscall)
	}

	return fmt.Sprintf("rule %d (%s)", p.origIndex(i), p.Rules[i].Syscall)
}

// expandGroups returns p with every rule on a group replaced by one rule per
// member, with the same architectures, action and conditions. It returns p
// itself when no rule names a group. The result remembers the original
// index of each rule, see origIndex.
//
// With strict false a rule on a group that does not exist is kept as it is
// (and so matches no call); otherwise it is an error wrapping
// [ErrUnknownGroup].
func (p *Policy) expandGroups(strict bool) (*Policy, error) {
	if !slices.ContainsFunc(p.Rules, func(r Rule) bool { return strings.HasPrefix(r.Syscall, "@") }) {
		return p, nil
	}

	q := *p
	q.Rules = make([]Rule, 0, len(p.Rules))
	m := &groupMap{}

	for i, r := range p.Rules {
		if !strings.HasPrefix(r.Syscall, "@") {
			q.Rules = append(q.Rules, r)
			m.orig = append(m.orig, p.origIndex(i))
			m.src = append(m.src, "")

			continue
		}

		names, err := ExpandGroup(r.Syscall)
		if err != nil {
			if strict {
				return nil, fmt.Errorf("seccomp: rule %d: %w", i, err)
			}

			q.Rules = append(q.Rules, r)
			m.orig = append(m.orig, i)
			m.src = append(m.src, "")

			continue
		}

		for _, n := range names {
			r.Syscall = n
			q.Rules = append(q.Rules, r)
			m.orig = append(m.orig, i)
			m.src = append(m.src, p.Rules[i].Syscall)
		}
	}

	q.groups = m

	return &q, nil
}
