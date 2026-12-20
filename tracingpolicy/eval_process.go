package tracingpolicy

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// maxBinaryPath is the longest executable path Tetragon keeps; a longer one,
// or an empty one, makes matchBinaries fail for every operator.
const maxBinaryPath = 256

// capBit returns the bit of a capability name, in any case.
func capBit(name string) (uint64, bool) {
	i := slices.Index(capNames[:], strings.ToUpper(strings.TrimSpace(name)))
	if i < 0 {
		return 0, false
	}

	return 1 << uint(i), true
}

// capMask returns the mask of a list of capability names; names it does not
// know are reported in unknown.
func capMask(names []string) (mask uint64, unknown []string) {
	for _, n := range names {
		b, ok := capBit(n)
		if !ok {
			unknown = append(unknown, n)

			continue
		}

		mask |= b
	}

	return mask, unknown
}

// namespaceKeys maps the namespace names of matchNamespaces to the keys of
// Process.Namespaces.
var namespaceKeys = map[string]string{
	"uts": "uts", "ipc": "ipc", "mnt": "mnt", "pid": "pid",
	"pidforchildren": "pid_for_children", "net": "net", "time": "time",
	"timeforchildren": "time_for_children", "cgroup": "cgroup", "user": "user",
}

func pidPath(base, field string, i int) string { return fmt.Sprintf("%s.%s[%d]", base, field, i) }

// ignored builds the check of a filter Tetragon does not look at.
func ignoredCheck(field string, i int, op Operator, values []string, pos Pos, why string) *check {
	return &check{
		field: field, index: i, op: op, values: values, pos: pos,
		run: func(*evalCtx) outcome {
			return outcome{matched: true, value: -1, observed: "ignored", note: why}
		},
	}
}

func compilePID(base string, fs []PIDFilter, i int) (*check, error) {
	f := fs[i]
	values := make([]string, len(f.Values))

	for j, x := range f.Values {
		values[j] = strconv.FormatUint(uint64(x), 10)
	}

	if i > 0 {
		return ignoredCheck("matchPIDs", i, f.Operator, values, f.Pos,
			"Tetragon evaluates only the first matchPIDs entry"), nil
	}

	if f.Operator != OpIn && f.Operator != OpNotIn {
		return nil, compileError(f.Pos, pidPath(base, "matchPIDs", i), "operator %q: matchPIDs takes In or NotIn", f.Operator)
	}

	vals := f.Values

	return &check{
		field: "matchPIDs", index: i, op: f.Operator, values: values, pos: f.Pos,
		run: func(c *evalCtx) outcome {
			pid := func(p *Process) uint32 {
				if f.IsNamespacePID {
					return p.NSPID
				}

				return p.PID
			}

			chain := []*Process{&c.ev.Process}
			label := "pid"

			if f.IsNamespacePID {
				label = "nspid"
			}

			oc := outcome{value: -1, observed: fmt.Sprintf("%s %d", label, pid(&c.ev.Process))}

			if f.FollowForks {
				if c.ev.Parent != nil {
					chain = append(chain, c.ev.Parent)
				}

				// Tetragon walks the process tree up to its root. Every user
				// process descends from PID 1 (in its PID namespace too), so
				// PID 1 is always on that walk; kernel threads descend from
				// kthreadd (PID 2) instead. The real agent never matches
				// matchPIDs NotIn [1] with followForks (testdata/oracle
				// matchpids-followforks).
				if userProcess(c.ev) {
					chain = append(chain, &Process{PID: 1, NSPID: 1})
				}

				oc.note = "followForks checks the process, its parent and PID 1, the root every user process descends from; other ancestors are not in the event"

				if f.IsNamespacePID && pid(&c.ev.Process) == 0 {
					oc.observed += " (unknown)"
					oc.note = "a namespace PID of 0 rejects the selector when followForks is set"

					return oc
				}
			}

			found := -1

			for _, p := range chain {
				if j := slices.Index(vals, pid(p)); j >= 0 {
					found = j

					break
				}
			}

			if f.Operator == OpIn {
				oc.matched = found >= 0
				oc.value = found
			} else {
				oc.matched = found < 0
			}

			return oc
		},
	}, nil
}

func compileNamespace(base string, f NamespaceFilter, i int) (*check, error) {
	path := pidPath(base, "matchNamespaces", i)

	key, ok := namespaceKeys[strings.ToLower(f.Namespace)]
	if !ok {
		return nil, compileError(f.Pos, path, "unknown namespace %q", f.Namespace)
	}

	if f.Operator != OpIn && f.Operator != OpNotIn {
		return nil, compileError(f.Pos, path, "operator %q: matchNamespaces takes In or NotIn", f.Operator)
	}

	type nsValue struct {
		host bool
		inum uint32
	}

	vals := make([]nsValue, len(f.Values))

	for j, s := range f.Values {
		if s == "host_ns" {
			vals[j] = nsValue{host: true}

			continue
		}

		n, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			return nil, compileError(f.Pos, path, "value %q is neither a namespace inode nor host_ns", s)
		}

		vals[j] = nsValue{inum: uint32(n)}
	}

	return &check{
		field: "matchNamespaces", index: i, op: f.Operator, values: f.Values, pos: f.Pos,
		run: func(c *evalCtx) outcome {
			ns, ok := c.ev.Process.Namespaces[key]
			if !ok {
				return outcome{value: -1, observed: key + " namespace unknown", note: "the event has no " + key + " namespace"}
			}

			oc := outcome{value: -1, observed: fmt.Sprintf("%s %d", key, ns.Inum)}
			if ns.IsHost {
				oc.observed += " (host)"
			}

			found := -1

			for j, v := range vals {
				if (v.host && ns.IsHost) || (!v.host && v.inum == ns.Inum) {
					found = j

					break
				}
			}

			if f.Operator == OpIn {
				oc.matched = found >= 0
				oc.value = found
			} else {
				oc.matched = found < 0
			}

			return oc
		},
	}, nil
}

func compileNamespaceChange(base string, f ChangesFilter, i int) (*check, error) {
	if f.Operator != OpIn && f.Operator != OpNotIn {
		return nil, compileError(f.Pos, pidPath(base, "matchNamespaceChanges", i), "operator %q: matchNamespaceChanges takes In or NotIn", f.Operator)
	}

	return &check{
		field: "matchNamespaceChanges", index: i, op: f.Operator, values: f.Values, pos: f.Pos,
		run: func(*evalCtx) outcome {
			return outcome{
				value:    -1,
				observed: "namespaces at exec are not in the event",
				note:     "matchNamespaceChanges compares the namespaces recorded at exec with the current ones; the event carries only the current ones, so it counts as not matching",
			}
		},
	}, nil
}

func compileCapabilityChange(base string, f CapabilityFilter, i int) (*check, error) {
	path := pidPath(base, "matchCapabilityChanges", i)

	if f.Operator != OpIn && f.Operator != OpNotIn {
		return nil, compileError(f.Pos, path, "operator %q: matchCapabilityChanges takes In or NotIn", f.Operator)
	}

	if _, unknown := capMask(f.Values); len(unknown) > 0 {
		return nil, compileError(f.Pos, path, "unknown capability %q", unknown[0])
	}

	return &check{
		field: "matchCapabilityChanges", index: i, op: f.Operator, values: f.Values, pos: f.Pos,
		run: func(*evalCtx) outcome {
			return outcome{
				value:    -1,
				observed: "capabilities at exec are not in the event",
				note:     "matchCapabilityChanges compares the capabilities recorded at exec with the current ones; the event carries only the current ones, so it counts as not matching",
			}
		},
	}, nil
}

func capSetOf(c *Capabilities, typ string) ([]string, error) {
	switch strings.ToLower(typ) {
	case "", "effective":
		return c.Effective, nil
	case "permitted":
		return c.Permitted, nil
	case "inheritable":
		return c.Inheritable, nil
	}

	return nil, fmt.Errorf("unknown capability set %q", typ)
}

func compileCapability(base string, fs []CapabilityFilter, i int) (*check, error) {
	f := fs[i]
	path := pidPath(base, "matchCapabilities", i)

	if i > 0 {
		return ignoredCheck("matchCapabilities", i, f.Operator, f.Values, f.Pos,
			"Tetragon evaluates only the first matchCapabilities entry"), nil
	}

	if f.Operator != OpIn && f.Operator != OpNotIn {
		return nil, compileError(f.Pos, path, "operator %q: matchCapabilities takes In or NotIn", f.Operator)
	}

	if _, err := capSetOf(&Capabilities{}, f.Type); err != nil {
		return nil, compileError(f.Pos, path, "%v", err)
	}

	mask, unknown := capMask(f.Values)
	if len(unknown) > 0 {
		return nil, compileError(f.Pos, path, "unknown capability %q", unknown[0])
	}

	return &check{
		field: "matchCapabilities", index: i, op: f.Operator, values: f.Values, pos: f.Pos,
		run: func(c *evalCtx) outcome {
			if !c.ev.Process.CapsKnown {
				return outcome{value: -1, observed: "capabilities unknown", note: "the event carries no capability sets (Tetragon leaves them out unless configured), so the filter cannot be decided"}
			}

			set, _ := capSetOf(&c.ev.Process.Caps, f.Type)
			have, _ := capMask(set)

			typ := f.Type
			if typ == "" {
				typ = "Effective"
			}

			oc := outcome{value: -1, observed: fmt.Sprintf("%s %v", strings.ToLower(typ), set)}

			if f.IsNamespaceCapability {
				if ns, ok := c.ev.Process.Namespaces["user"]; ok && ns.IsHost {
					oc.observed += " (host user namespace)"
					oc.note = "isNamespaceCapability rejects a process in the host user namespace"

					return oc
				}
			}

			common := have & mask
			if f.Operator == OpIn {
				oc.matched = common != 0

				if oc.matched {
					for j, v := range f.Values {
						if b, _ := capBit(v); b&have != 0 {
							oc.value = j

							break
						}
					}
				}
			} else {
				oc.matched = common == 0
			}

			return oc
		},
	}, nil
}

// compileBinary compiles a matchBinaries or matchParentBinaries entry.
func compileBinary(base, field string, f BinaryFilter, i int, parent bool) (*check, error) {
	path := pidPath(base, field, i)

	switch f.Operator {
	case OpIn, OpNotIn, OpPrefix, OpNotPrefix, OpPostfix, OpNotPostfix:
	default:
		return nil, compileError(f.Pos, path, "operator %q is not valid for %s", f.Operator, field)
	}

	if f.FollowChildren && f.Operator != OpIn && f.Operator != OpNotIn {
		return nil, compileError(f.Pos, path, "followChildren works with In and NotIn only")
	}

	if len(f.Values) == 0 {
		// Tetragon ignores a filter without values.
		return ignoredCheck(field, i, f.Operator, f.Values, f.Pos, "a filter without values is ignored"), nil
	}

	for _, v := range f.Values {
		if len(v) >= maxBinaryPath {
			return nil, compileError(f.Pos, path, "path of %d bytes is longer than the %d bytes Tetragon accepts", len(v), maxBinaryPath-1)
		}
	}

	op := f.Operator
	vals := f.Values

	positive := op == OpIn || op == OpPrefix || op == OpPostfix
	test := func(bin string) int {
		for j, v := range vals {
			ok := false

			switch op {
			case OpIn, OpNotIn:
				ok = bin == v
			case OpPrefix, OpNotPrefix:
				ok = strings.HasPrefix(bin, v)
			default:
				ok = strings.HasSuffix(bin, v)
			}

			if ok {
				return j
			}
		}

		return -1
	}

	return &check{
		field: field, index: i, op: op, values: vals, pos: f.Pos,
		run: func(c *evalCtx) outcome {
			bin := c.ev.Process.Binary

			var anc []string

			if parent {
				if c.ev.Parent == nil {
					return outcome{matched: true, value: -1, observed: "parent unknown", note: "the parent is not known, so Tetragon skips matchParentBinaries"}
				}

				bin = c.ev.Parent.Binary

				if len(c.ev.Ancestors) > 1 {
					anc = c.ev.Ancestors[1:]
				}
			} else {
				anc = c.ev.Ancestors
				if len(anc) == 0 && c.ev.Parent != nil {
					anc = []string{c.ev.Parent.Binary}
				}
			}

			oc := outcome{value: -1, observed: strconv.Quote(bin)}

			if bin == "" || len(bin) > maxBinaryPath {
				oc.note = "an empty or over-long executable path fails matchBinaries for every operator"

				return oc
			}

			j := test(bin)

			if f.FollowChildren {
				if j < 0 {
					for _, a := range anc {
						if j = test(a); j >= 0 {
							oc.observed += " (ancestor " + strconv.Quote(a) + ")"
							oc.note = "followChildren looks at the ancestors the event carries; Tetragon tracks exec of the listed binaries since the policy loaded"

							break
						}
					}
				}
			}

			if positive {
				oc.matched = j >= 0
				oc.value = j
			} else {
				oc.matched = j < 0
			}

			return oc
		},
	}, nil
}

// userProcess reports whether ev happened in a user process, which descends
// from PID 1, rather than in a kernel thread or the idle task.
func userProcess(ev *Event) bool {
	p := &ev.Process
	if p.PID == 0 || p.PID == 2 || p.Binary == "" {
		return false
	}

	return ev.Parent == nil || ev.Parent.PID != 2
}
