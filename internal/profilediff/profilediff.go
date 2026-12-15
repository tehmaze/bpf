package profilediff

import (
	"fmt"
	"slices"
	"strings"

	"github.com/tehmaze/bpf/features"
)

// A Change is one feature that two sets answer differently, with the scopes
// (program types or architectures) the answer differs in.
type Change struct {
	// Category is the first part of the feature key: "helper", "isa", "prog".
	Category string

	// Name is the feature within its category: "bpf_loop" is "loop".
	Name string

	// From and To are the states in the first and in the second set.
	From, To features.State

	// FromValue and ToValue are the values of a limit, zero otherwise.
	FromValue, ToValue uint64

	// Scope lists the program types or architectures the change holds for,
	// sorted; it is empty for features that have no scope.
	Scope []string
}

// scoped are the categories whose keys carry a scope between the category and
// the name: "helper:xdp:redirect_map", "syscall:x86_64:clone3".
var scoped = map[string]bool{"helper": true, "attach": true, "syscall": true}

// Group merges the differences of a diff by feature: the per program type and
// per architecture entries of one feature with the same change become one
// Change. The order of the differences is kept, by first appearance.
func Group(ds []features.Difference) []Change {
	type groupKey struct {
		cat, name string
		from, to  features.State
		fv, tv    uint64
	}
	var out []Change
	index := map[groupKey]int{}
	for _, d := range ds {
		cat, rest, _ := strings.Cut(d.Key, ":")
		scope, name := "", rest
		if scoped[cat] {
			if s, n, ok := strings.Cut(rest, ":"); ok {
				scope, name = s, n
			}
		}
		k := groupKey{cat, name, d.A, d.B, d.AValue, d.BValue}
		i, ok := index[k]
		if !ok {
			i = len(out)
			index[k] = i
			out = append(out, Change{Category: cat, Name: name, From: d.A, To: d.B, FromValue: d.AValue, ToValue: d.BValue})
		}
		if scope != "" {
			out[i].Scope = append(out[i].Scope, scope)
		}
	}
	for i := range out {
		slices.Sort(out[i].Scope)
	}
	return out
}

// Key returns the key of the feature without its scope: "helper:loop".
func (c Change) Key() string { return c.Category + ":" + c.Name }

// Format renders the change as "helper loop: absent -> present (xdp, sched_cls)".
// A scope of more than maxScope entries is cut and its size added; maxScope
// zero or less lists every entry.
func (c Change) Format(maxScope int) string {
	var b strings.Builder
	b.WriteString(c.Category)
	b.WriteByte(' ')
	b.WriteString(c.Name)
	b.WriteString(": ")
	if c.Category == "limit" {
		fmt.Fprintf(&b, "%s -> %s", limitText(c.From, c.FromValue), limitText(c.To, c.ToValue))
	} else {
		fmt.Fprintf(&b, "%s -> %s", c.From, c.To)
	}
	if n := len(c.Scope); n > 0 {
		b.WriteString(" (")
		if maxScope > 0 && n > maxScope {
			b.WriteString(strings.Join(c.Scope[:maxScope], ", "))
			fmt.Fprintf(&b, ", and %d more", n-maxScope)
		} else {
			b.WriteString(strings.Join(c.Scope, ", "))
		}
		b.WriteByte(')')
	}
	return b.String()
}

// String is Format with every scope entry listed.
func (c Change) String() string { return c.Format(0) }

func limitText(st features.State, v uint64) string {
	if st != features.Present {
		return st.String()
	}
	return fmt.Sprint(v)
}

// Backported reports whether the change is the second set having what the
// first lacks: Absent before, Present after.
func (c Change) Backported() bool {
	return c.From == features.Absent && c.To == features.Present
}

// Removed reports whether the second set lacks what the first has.
func (c Change) Removed() bool {
	return c.From == features.Present && c.To == features.Absent
}

// Decided reports whether both states are known: no Unknown on either side.
func (c Change) Decided() bool {
	return c.From != features.Unknown && c.To != features.Unknown
}
