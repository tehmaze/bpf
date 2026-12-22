package tetragon

import (
	"fmt"
	"slices"
	"strings"
)

// outcome is the result of one filter on one event.
type outcome struct {
	matched  bool
	value    int
	observed string
	note     string

	// touch is set by a changes filter that, in Tetragon, marks the
	// selector as having seen a change: see touchedBy.
	touch bool

	// missing says which data the filter needs and the event lacks, when that
	// leaves open whether it matches.
	missing string
}

// undecided builds the outcome of a filter that the event has no data for.
func undecided(observed, missing string) outcome {
	return outcome{value: -1, observed: observed, note: missing, missing: missing}
}

// miss builds the outcome of a filter that did not match.
func miss(observed string) outcome { return outcome{value: -1, observed: observed} }

// check is one compiled filter.
type check struct {
	field  string
	index  int
	arg    string
	op     Operator
	values []string
	pos    Pos
	run    func(*evalCtx) outcome
}

func (ck *check) trace(oc outcome) FilterTrace {
	return FilterTrace{
		Field:    ck.field,
		Index:    ck.index,
		Arg:      ck.arg,
		Operator: ck.op,
		Values:   ck.values,
		Observed: oc.observed,
		Matched:  oc.matched,
		Value:    oc.value,
		Note:     oc.note,
		Pos:      ck.pos,
	}
}

// selPlan is a compiled selector.
type selPlan struct {
	sel       *Selector
	checks    []*check
	retChecks []*check
}

// hookPlan is a compiled hook.
type hookPlan struct {
	hook  *Hook
	calls []string
	sels  []*selPlan

	// notes are added to every verdict of the hook.
	notes []string

	// gates are the reasons why Tetragon may not run the hook, which make
	// every verdict unknown in which it would act.
	gates []string
}

// binariesKey is a selector index of the hooks of one kind.
type binariesKey struct {
	kind HookKind
	sel  int
}

// sharedBinaries is the matchBinaries that a selector index of every hook of a
// kind gets in a multi program: the one of the last hook that has it.
type sharedBinaries struct {
	hook    *Hook
	filters []BinaryFilter
}

// sharedMatchBinaries returns, per kind and selector index, the matchBinaries of
// the last hook with a matchBinaries at that index. Tetragon writes the
// matchBinaries options and paths of a kprobe-multi or uprobe-multi program into
// maps keyed by selector index only, so with several hooks the last one overwrites
// the others (seen with v1.7.1 and v1.8.0 in testdata/oracle). Hooks whose
// selector has no matchBinaries are left alone: the recordings do not show
// what happens to them.
func sharedMatchBinaries(hooks []*Hook) map[binariesKey]sharedBinaries {
	out := map[binariesKey]sharedBinaries{}

	for _, h := range hooks {
		for i, s := range h.Selectors {
			if len(s.MatchBinaries) > 0 {
				out[binariesKey{h.Kind, i}] = sharedBinaries{hook: h, filters: s.MatchBinaries}
			}
		}
	}

	return out
}

// evalCtx is the state of one evaluation.
type evalCtx struct {
	ev   *Event
	plan *hookPlan
	v    *Verdict

	// args has the event's value for each of the hook's args, nil for one
	// that was not captured.
	args []*Value

	// base is the baseline a session has for the process, nil when the
	// event is evaluated on its own.
	base *baseline
}

// compileError builds the error for a filter that cannot be compiled.
func compileError(pos Pos, path, format string, args ...any) error {
	return Diagnostics{{
		Code:     CodeValue,
		Severity: SeverityError,
		Pos:      pos,
		Path:     path,
		Message:  fmt.Sprintf(format, args...),
	}}
}

func hookPath(h *Hook) string {
	switch h.Kind {
	case HookTracepoint:
		return fmt.Sprintf("spec.tracepoints[%d]", h.Index)
	case HookLSM:
		return fmt.Sprintf("spec.lsmhooks[%d]", h.Index)
	case HookUprobe:
		return fmt.Sprintf("spec.uprobes[%d]", h.Index)
	case HookUSDT:
		return fmt.Sprintf("spec.usdts[%d]", h.Index)
	}

	return fmt.Sprintf("spec.kprobes[%d]", h.Index)
}

func compileHook(p *Policy, h *Hook, bins map[binariesKey]sharedBinaries, maps *sharedMaps) (*hookPlan, error) {
	hp := &hookPlan{hook: h, calls: h.Calls}
	if len(hp.calls) == 0 && h.Call != "" {
		hp.calls = []string{h.Call}
	}

	if len(h.Unsupported) > 0 {
		hp.notes = append(hp.notes, fmt.Sprintf("the hook has %s, which is not evaluated", strings.Join(h.Unsupported, ", ")))
	}

	if slices.Contains(h.Unsupported, "binaryDigests") {
		hp.gates = append(hp.gates, "the uprobe is attached only when the digest of its binary is in binaryDigests, which is not checked")
	}

	for _, name := range []string{"hostSelector", "nodeSelector"} {
		if slices.Contains(p.Spec.Unsupported, name) {
			hp.gates = append(hp.gates, fmt.Sprintf("spec.%s decides whether the policy applies, which is not evaluated", name))
		}
	}

	for i, s := range h.Selectors {
		filters, binBase := s.MatchBinaries, fmt.Sprintf("%s.selectors[%d]", hookPath(h), i)

		if sb, ok := bins[binariesKey{h.Kind, i}]; ok && len(s.MatchBinaries) > 0 && sb.hook != h && !sameBinaries(s.MatchBinaries, sb.filters) {
			filters, binBase = sb.filters, fmt.Sprintf("%s.selectors[%d]", hookPath(sb.hook), i)
			hp.notes = append(hp.notes, fmt.Sprintf(
				"selector %d uses the matchBinaries of %s: Tetragon's %[3]s-multi program keeps one matchBinaries per selector index for all %[3]ss of a policy, and the last hook's wins (attach with --disable-%[3]s-multi to keep each hook's own)",
				i, binBase, multiProbe(h.Kind)))
		}

		sp, err := compileSelector(p, h, i, s, filters, binBase, maps)
		if err != nil {
			return nil, err
		}

		hp.sels = append(hp.sels, sp)
	}

	return hp, nil
}

func compileSelector(p *Policy, h *Hook, i int, s *Selector, bins []BinaryFilter, binBase string, maps *sharedMaps) (*selPlan, error) {
	sp := &selPlan{sel: s}
	base := fmt.Sprintf("%s.selectors[%d]", hookPath(h), i)

	add := func(ck *check, err error) error {
		if err != nil {
			return err
		}

		if ck != nil {
			sp.checks = append(sp.checks, ck)
		}

		return nil
	}

	for j := range s.MatchPIDs {
		if err := add(compilePID(base, s.MatchPIDs, j)); err != nil {
			return nil, err
		}
	}

	for j := range s.MatchNamespaces {
		if err := add(compileNamespace(base, s.MatchNamespaces[j], j)); err != nil {
			return nil, err
		}
	}

	for j := range s.MatchNamespaceChanges {
		if err := add(compileNamespaceChange(base, s.MatchNamespaceChanges[j], j)); err != nil {
			return nil, err
		}
	}

	for j := range s.MatchCapabilities {
		if err := add(compileCapability(base, s.MatchCapabilities, j)); err != nil {
			return nil, err
		}
	}

	for j := range s.MatchCapabilityChanges {
		if err := add(compileCapabilityChange(base, s.MatchCapabilityChanges[j], j)); err != nil {
			return nil, err
		}
	}

	for j := range bins {
		if err := add(compileBinary(binBase, "matchBinaries", bins[j], j, false)); err != nil {
			return nil, err
		}
	}

	for j := range s.MatchParentBinaries {
		if err := add(compileBinary(base, "matchParentBinaries", s.MatchParentBinaries[j], j, true)); err != nil {
			return nil, err
		}
	}

	for j := range s.MatchArgs {
		if err := add(compileArgFilter(p, h, base, "matchArgs", j, s.MatchArgs[j], false, maps, i)); err != nil {
			return nil, err
		}
	}

	for j := range s.MatchReturnArgs {
		if !h.Return {
			return nil, compileError(s.MatchReturnArgs[j].Pos, fmt.Sprintf("%s.matchReturnArgs[%d]", base, j),
				"matchReturnArgs needs a hook with return: true")
		}

		ck, err := compileArgFilter(p, h, base, "matchReturnArgs", j, s.MatchReturnArgs[j], true, nil, i)
		if err != nil {
			return nil, err
		}

		sp.retChecks = append(sp.retChecks, ck)
	}

	return sp, nil
}

// findHooks returns the plans of the hooks ev belongs to, in policy order.
func (e *Evaluator) findHooks(ev *Event) []*hookPlan {
	var found []*hookPlan

	for _, hp := range e.hooks {
		if hp.matches(ev) {
			found = append(found, hp)
		}
	}

	return found
}

func (hp *hookPlan) matches(ev *Event) bool {
	h := hp.hook

	switch h.Kind {
	case HookTracepoint:
		if ev.Kind == EventKprobe || ev.Kind == EventLSM || ev.Kind == EventUprobe || ev.Kind == EventUSDT {
			return false
		}

		return h.Subsystem == ev.Subsystem && h.Event == ev.Event
	case HookLSM:
		return ev.Kind == EventLSM && h.Call == ev.Function
	case HookUprobe:
		return ev.Kind == EventUprobe && h.Path == ev.Path && h.matchesSymbol(ev.Symbol)
	case HookUSDT:
		return ev.Kind == EventUSDT && h.Path == ev.Path && h.Provider == ev.Provider && h.Probe == ev.Probe
	default:
		if ev.Kind == EventTracepoint || ev.Kind == EventLSM || ev.Kind == EventUprobe || ev.Kind == EventUSDT {
			return false
		}

		for _, c := range hp.calls {
			if c == ev.Function {
				return true
			}

			if h.Syscall && normSyscall(c) == normSyscall(ev.Function) {
				return true
			}
		}

		return false
	}
}

// matchesSymbol reports whether a uprobe fires for symbol: one of its
// symbols, or any symbol when it attaches by offset or address only.
func (h *Hook) matchesSymbol(symbol string) bool {
	if len(h.Symbols) == 0 {
		return true
	}

	return slices.Contains(h.Symbols, symbol)
}

// archPrefixes are the prefixes the kernel gives system call symbols.
var archPrefixes = []string{"__x64_", "__x32_", "__arm64_", "__ia32_", "__riscv_", "__s390x_"}

// normSyscall reduces "__x64_sys_write", "sys_write" and "write" to
// "write".
func normSyscall(s string) string {
	for _, p := range archPrefixes {
		if rest, ok := strings.CutPrefix(s, p); ok {
			s = rest

			break
		}
	}

	return strings.TrimPrefix(s, "sys_")
}

// mapArgs lines the event's values up with the hook's args. Tetragon omits
// args of type nop from its export, and args of a USDT probe without a type, so
// a shorter event is matched without them.
func mapArgs(h *Hook, ev *Event) []*Value {
	out := make([]*Value, len(h.Args))

	if len(ev.Args) == len(h.Args) {
		for i := range ev.Args {
			out[i] = &ev.Args[i]
		}

		return out
	}

	j := 0

	for i, a := range h.Args {
		if a.Type == "nop" || h.Kind == HookUSDT && classify(a.Type) == classAuto && a.Resolve == "" {
			continue
		}

		if j < len(ev.Args) {
			out[i] = &ev.Args[j]
			j++
		}
	}

	return out
}

// sameBinaries reports whether two matchBinaries lists match the same
// processes.
func sameBinaries(a, b []BinaryFilter) bool {
	if len(a) != len(b) {
		return false
	}

	for i := range a {
		if a[i].Operator != b[i].Operator || a[i].FollowChildren != b[i].FollowChildren || !slices.Equal(a[i].Values, b[i].Values) {
			return false
		}
	}

	return true
}
