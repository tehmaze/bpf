package tetragon

import (
	"fmt"
	"slices"
	"strings"
)

// matchNamespaceChanges and matchCapabilityChanges compare the state of the
// process when the hook fires with a baseline Tetragon keeps per process.
//
// The baseline (struct execve_map_value, bpf/lib/process.h:357-366, the
// agent's per-TGID process map) is set at the fork and the first exec, and
// replaced after a posted match:
//
//   - at the fork (kprobe wake_up_new_task, bpf/process/bpf_fork.c:122-131),
//     from the new task;
//   - at the first exec after the fork, from the exec event's namespaces
//     and credentials (execve_send_event, bpf/process/bpf_execve_event.h:
//     323-352): only when the entry still has EVENT_COMMON_FLAG_CLONE, which
//     that exec clears, so a later exec of the same process keeps the
//     baseline of the first;
//   - when a call that a changes filter saw a change in is posted, from the
//     task at that call (generic_output in bpf/process/generic_calls.h,
//     driven by sel->match_ns and sel->match_cap, which the filters set in
//     bpf/process/pfilter.h).
//
// The last rule is the same in v1.7.1 and v1.8.0 and was confirmed by the
// recordings testdata/oracle/*/matchnamespacechanges-reset and
// matchcapabilitychanges-reset:
//
//   - The baseline is per process, not per hook or policy: after a hook
//     posted a change, no hook reports that change again.
//   - The update replaces the whole state: every namespace type, and all
//     three capability sets, whichever the filter looked at. A hook that
//     watches another namespace type, or the permitted set, then sees no
//     change either.
//   - The call has to be posted. A match followed by NoPost, or by an
//     argument filter that rejects every selector, leaves the baseline as
//     it was. Return probes never update it.
//   - The mark is per call, set by any selector whose process filters
//     reached the changes filter, and never cleared: a selector that matched
//     a change but failed on its arguments still updates the baseline when
//     another selector of the hook posts the call. For matchNamespaceChanges
//     a listed type with no baseline (inode 0) marks the call as well.
//
// The evaluator models the update in a Session: Evaluator.EvaluateIn and
// EvaluateAllIn take the events of a run in order. Evaluate and EvaluateAll
// look at one event alone and compare with the baseline of the exec, which is
// what the first call of a process sees.
//
// matchNamespaceChanges takes one entry (ParseMatchNamespaceChanges,
// pkg/selectors/kernel.go:1823-1840), types In or NotIn, and its values are
// namespace types (kernel.go:1798-1821). The check is
// process_filter_namespace_change (bpf/process/pfilter.h:192-238): In looks
// at the listed types, NotIn at every type that is not listed; the filter
// accepts when one of those namespaces has another inode number than at the
// baseline. A type whose baseline inode is 0 (never recorded) is skipped. A
// process with no entry in the process map is rejected.
//
// matchCapabilityChanges parses like matchCapabilities (kernel.go:1897-1906,
// ParseMatchCaps at 1860-1893), and BPF reads only the first entry. The check
// is process_filter_capability_change (pfilter.h:263-309), on the one
// capability set the entry names (Effective by default): the filter accepts
// In when the listed capabilities differ between baseline and now, in either
// direction (a gain and a loss both count). It accepts NotIn when the listed
// ones are the same but some other capability of that set differs. A change
// in other capabilities does not satisfy In, and a change in listed ones does
// not satisfy NotIn. isNamespaceCapability rejects a process in the host
// user namespace, as for matchCapabilities.
//
// The export does not show the change: a kprobe event carries the ns and
// cap of the process_exec event (see ReadExport). Process.Namespaces and
// Process.Caps are what the filters see at the hook; for an export they equal
// the baseline unless EventSet.ApplyCurrent overlays the state at the hook.

// nsTypeBits are the bits of the namespace types in the mask Tetragon builds
// from the values (ns_* in bpf/lib/process.h:224-234), with the export key
// of each.
var nsTypeBits = [...]struct{ name, key string }{
	{"uts", "uts"}, {"ipc", "ipc"}, {"mnt", "mnt"}, {"pid", "pid"},
	{"pidforchildren", "pid_for_children"}, {"net", "net"}, {"time", "time"},
	{"timeforchildren", "time_for_children"}, {"cgroup", "cgroup"}, {"user", "user"},
}

// stateAtExecNote explains a changes filter that saw no change in an
// exported event, which shows the state at the last exec.
const stateAtExecNote = "the export shows the process as it was at its last exec, so a change made after that exec cannot be seen"

// sameNamespace compares two namespaces by inode number. A namespace known
// only as the host one (a fixture can say host without a number) is the same
// as another host namespace.
func sameNamespace(a, b Namespace) bool {
	if a.Inum != 0 && b.Inum != 0 {
		return a.Inum == b.Inum
	}

	return a.Inum == b.Inum && a.IsHost == b.IsHost
}

func compileNamespaceChange(base string, f ChangesFilter, i int) (*check, error) {
	path := pidPath(base, "matchNamespaceChanges", i)

	if f.Operator != OpIn && f.Operator != OpNotIn {
		return nil, compileError(f.Pos, path, "operator %q: matchNamespaceChanges takes In or NotIn", f.Operator)
	}

	if i > 0 {
		return ignoredCheck("matchNamespaceChanges", i, f.Operator, f.Values, f.Pos,
			"Tetragon accepts one matchNamespaceChanges entry per selector"), nil
	}

	var listed uint

	for _, v := range f.Values {
		j := slices.IndexFunc(nsTypeBits[:], func(t struct{ name, key string }) bool { return t.name == strings.ToLower(v) })
		if j < 0 {
			return nil, compileError(f.Pos, path, "unknown namespace type %q", v)
		}

		listed |= 1 << uint(j)
	}

	return &check{
		field: "matchNamespaceChanges", index: i, op: f.Operator, values: f.Values, pos: f.Pos,
		run: func(c *evalCtx) outcome {
			p := &c.ev.Process

			baseNS, from := c.nsBaseline()

			if baseNS == nil || p.Namespaces == nil {
				return undecided("namespaces at exec unknown", "the event does not have the namespaces both at exec and now (Tetragon leaves them out unless it runs with --enable-process-ns, and the process_exec event must be in the export)")
			}

			oc := outcome{value: -1}

			var seen, gaps []string

			for j, t := range nsTypeBits {
				if (listed&(1<<uint(j)) != 0) != (f.Operator == OpIn) {
					continue
				}

				was, ok := baseNS[t.key]
				now, have := p.Namespaces[t.key]

				switch {
				case !ok || (was.Inum == 0 && !was.IsHost):
					seen = append(seen, t.name+" baseline unset")
					oc.touch = true
				case !have:
					seen = append(seen, t.name+" unknown now")
					gaps = append(gaps, t.name)
				case sameNamespace(was, now):
					seen = append(seen, fmt.Sprintf("%s %d unchanged", t.name, now.Inum))
				default:
					seen = append(seen, fmt.Sprintf("%s %d -> %d", t.name, was.Inum, now.Inum))
					oc.matched, oc.touch = true, true

					if oc.value < 0 && f.Operator == OpIn {
						oc.value = slices.IndexFunc(f.Values, func(v string) bool { return strings.EqualFold(v, t.name) })
					}
				}
			}

			oc.observed = "exec -> now: " + strings.Join(seen, ", ")
			if from != "" {
				oc.observed = "earlier match -> now: " + strings.Join(seen, ", ")
				oc.note = "the baseline is " + from + ", not the state at exec: Tetragon takes the current namespaces as the new baseline when a call that matched a change is posted"
			}

			if !oc.matched && len(gaps) > 0 {
				oc.missing = "the event does not have the current " + strings.Join(gaps, ", ") + " namespace"
				oc.note = oc.missing
			}

			if len(seen) == 0 {
				oc.observed = "no namespace type to compare"
			}

			if !oc.matched && p.StateAtExec {
				oc.note, oc.missing = stateAtExecNote, stateAtExecNote
			}

			return oc
		},
	}, nil
}

func compileCapabilityChange(base string, f CapabilityFilter, i int) (*check, error) {
	path := pidPath(base, "matchCapabilityChanges", i)

	if f.Operator != OpIn && f.Operator != OpNotIn {
		return nil, compileError(f.Pos, path, "operator %q: matchCapabilityChanges takes In or NotIn", f.Operator)
	}

	if _, err := capSetOf(&Capabilities{}, f.Type); err != nil {
		return nil, compileError(f.Pos, path, "%v", err)
	}

	mask, unknown := capMask(f.Values)
	if len(unknown) > 0 {
		return nil, compileError(f.Pos, path, "unknown capability %q", unknown[0])
	}

	if i > 0 {
		return ignoredCheck("matchCapabilityChanges", i, f.Operator, f.Values, f.Pos,
			"Tetragon evaluates only the first matchCapabilityChanges entry"), nil
	}

	return &check{
		field: "matchCapabilityChanges", index: i, op: f.Operator, values: f.Values, pos: f.Pos,
		run: func(c *evalCtx) outcome {
			p := &c.ev.Process

			host, known := c.hostUserNS()
			if f.IsNamespaceCapability && host {
				return outcome{value: -1, observed: "host user namespace", note: hostUserNSNote}
			}

			baseCaps, from := c.capsBaseline()

			if baseCaps == nil || !p.CapsKnown {
				return undecided("capabilities at exec unknown", "the event does not have the capability sets both at exec and now (Tetragon leaves them out unless it runs with --enable-process-cred, and the process_exec event must be in the export)")
			}

			typ := f.Type
			if typ == "" {
				typ = "Effective"
			}

			wasSet, _ := capSetOf(baseCaps, f.Type)
			nowSet, _ := capSetOf(&p.Caps, f.Type)
			was, _ := capMask(wasSet)
			now, _ := capMask(nowSet)

			gained, lost := capsFromMask(now&^was), capsFromMask(was&^now)
			oc := outcome{value: -1, observed: fmt.Sprintf("%s at exec %v, now %v (gained %v, lost %v)", strings.ToLower(typ), wasSet, nowSet, gained, lost)}

			if from != "" {
				oc.observed = fmt.Sprintf("%s at earlier match %v, now %v (gained %v, lost %v)", strings.ToLower(typ), wasSet, nowSet, gained, lost)
				oc.note = "the baseline is " + from + ", not the state at exec: Tetragon takes the current capabilities as the new baseline when a call that matched a change is posted"
			}

			switch {
			case was&mask != now&mask:
				oc.matched = f.Operator == OpIn
			case was != now:
				oc.matched = f.Operator == OpNotIn
			}

			if oc.matched && f.IsNamespaceCapability && !known {
				return undecided(oc.observed, noUserNS)
			}

			oc.touch = oc.matched

			if !oc.matched && p.StateAtExec {
				oc.note, oc.missing = stateAtExecNote, stateAtExecNote
			}

			if oc.matched && f.Operator == OpIn {
				for j, v := range f.Values {
					if b, _ := capBit(v); (was^now)&b != 0 {
						oc.value = j

						break
					}
				}
			}

			return oc
		},
	}, nil
}
