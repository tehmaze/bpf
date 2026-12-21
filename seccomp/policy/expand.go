package policy

import (
	"regexp"
	"strings"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/seccomp"
)

// selectorRE is the shape of a selector.
var selectorRE = regexp.MustCompile(`^!?@?[a-z0-9_:-]+$`)

// systemdPrefix starts the name of a group of systemd.
const systemdPrefix = "systemd:"

// callPrefix starts the name of a call family of package seccomp.
const callPrefix = "call:"

// selector is a parsed element of a syscalls list.
type selector struct {
	neg   bool
	group bool
	name  string
}

// parseSelector splits a selector into its parts. ok is false when it does
// not have the shape of a selector.
func parseSelector(s string) (sel selector, ok bool) {
	if !selectorRE.MatchString(s) {
		return selector{}, false
	}

	if rest, found := strings.CutPrefix(s, "!"); found {
		sel.neg, s = true, rest
	}

	if rest, found := strings.CutPrefix(s, "@"); found {
		sel.group, s = true, rest
	}

	sel.name = s

	// A colon belongs to @systemd: and @call: only.
	if strings.Contains(s, ":") && (!sel.group || (!strings.HasPrefix(s, systemdPrefix) && !strings.HasPrefix(s, callPrefix))) {
		return selector{}, false
	}

	return sel, true
}

// nameSet is a set of syscall names. The value is true for a name that was
// written out (directly or in a user group) and false for one that came
// from a built-in or systemd group; only the second kind is limited by the
// target kernel.
type nameSet map[string]bool

// expander turns selector lists into name sets.
type expander struct {
	// user holds the user groups, by name without "@".
	user map[string][]string

	// systemd is the systemd release of @systemd: groups, 0 for the newest one.
	systemd int

	memo  map[string]nameSet
	state map[string]int // 1 in progress, 2 done, 3 failed
}

// group expands a user or built-in group. ok is false for a group that does
// not exist or that is part of a cycle.
func (e *expander) group(name string) (nameSet, bool) {
	if e.memo == nil {
		e.memo = map[string]nameSet{}
		e.state = map[string]int{}
	}

	if strings.HasPrefix(name, systemdPrefix) {
		return e.systemdGroup(name)
	}

	if strings.HasPrefix(name, callPrefix) {
		return e.callFamily(name)
	}

	switch e.state[name] {
	case 1, 3:
		e.state[name] = 3

		return nil, false
	case 2:
		return e.memo[name], true
	}

	e.state[name] = 1

	list, user := e.user[name]
	if !user {
		var ok bool
		if list, ok = builtinGroup(name); !ok {
			e.state[name] = 3

			return nil, false
		}
	}

	set := nameSet{}

	for _, s := range list {
		sel, ok := parseSelector(s)
		if !ok {
			continue
		}

		e.apply(set, sel, user)
	}

	if e.state[name] == 3 {
		return nil, false
	}

	e.state[name], e.memo[name] = 2, set

	return set, true
}

// callFamily expands a call family of package seccomp.
func (e *expander) callFamily(name string) (nameSet, bool) {
	if set, ok := e.memo[name]; ok {
		return set, true
	}

	names, err := seccomp.ExpandGroup("@" + name)
	if err != nil {
		return nil, false
	}

	set := make(nameSet, len(names))
	for _, n := range names {
		set[n] = false
	}

	e.memo[name] = set

	return set, true
}

func (e *expander) systemdGroup(name string) (nameSet, bool) {
	if set, ok := e.memo[name]; ok {
		return set, true
	}

	names, err := seccomp.SystemdGroup(e.systemd, "@"+strings.TrimPrefix(name, systemdPrefix))
	if err != nil {
		return nil, false
	}

	set := make(nameSet, len(names))
	for _, n := range names {
		set[n] = false
	}

	e.memo[name] = set

	return set, true
}

// apply adds or removes the names of sel; explicit says whether a name
// selector counts as written out.
func (e *expander) apply(set nameSet, sel selector, explicit bool) {
	var add nameSet

	if sel.group {
		g, ok := e.group(sel.name)
		if !ok {
			return
		}

		add = g
	} else {
		add = nameSet{sel.name: explicit}
	}

	for n, ex := range add {
		switch {
		case sel.neg:
			delete(set, n)
		case sel.group:
			set[n] = set[n] || ex
		default:
			set[n] = set[n] || explicit
		}
	}
}

// eval applies the selectors of list from left to right. Elements that are
// not valid selectors are skipped; Validate reports them.
func (e *expander) eval(list []string, explicit bool) nameSet {
	set := nameSet{}

	for _, s := range list {
		if sel, ok := parseSelector(s); ok {
			e.apply(set, sel, explicit)
		}
	}

	return set
}

// presentOn reports whether name is a call of arch, and for a name that was
// not written out, one that exists in kernel k.
func presentOn(a seccomp.Arch, name string, explicit bool, k bpf.KernelVersion) bool {
	if _, ok := a.Syscall(name); !ok {
		return false
	}

	if explicit || k.IsZero() {
		return true
	}

	since, ok := a.SyscallSince(name)

	return !ok || k.AtLeast(since)
}

// allSyscallNames returns every name in the tables of the arches, sorted.
func allSyscallNames(arches []seccomp.Arch) []string {
	seen := map[string]bool{}

	for _, a := range arches {
		for n := range a.Syscalls() {
			seen[n] = true
		}
	}

	return sortedKeys(seen)
}

// describeCycle formats the path of a group cycle.
func describeCycle(path []string) string {
	parts := make([]string, len(path))
	for i, p := range path {
		parts[i] = "@" + p
	}

	return strings.Join(parts, " -> ")
}

// findCycle looks for a cycle among the user groups reachable from start
// and returns its path, closed (a -> b -> a), or nil.
func findCycle(user map[string][]string, start string) []string {
	var stack []string

	onStack := map[string]bool{}
	done := map[string]bool{}

	var visit func(n string) []string

	visit = func(n string) []string {
		if onStack[n] {
			i := 0
			for stack[i] != n {
				i++
			}

			return append(append([]string{}, stack[i:]...), n)
		}

		if done[n] {
			return nil
		}

		onStack[n] = true
		stack = append(stack, n)

		list := user[n]
		if list == nil {
			list, _ = builtinGroup(n)
		}

		for _, s := range list {
			sel, ok := parseSelector(s)
			if !ok || !sel.group || strings.HasPrefix(sel.name, systemdPrefix) || strings.HasPrefix(sel.name, callPrefix) {
				continue
			}

			if c := visit(sel.name); c != nil {
				return c
			}
		}

		stack = stack[:len(stack)-1]
		onStack[n], done[n] = false, true

		return nil
	}

	return visit(start)
}
