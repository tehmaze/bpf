package tracingpolicy

import (
	"fmt"
	"strings"
)

// outcome is the result of one filter on one event.
type outcome struct {
	matched  bool
	value    int
	observed string
	note     string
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
}

// evalCtx is the state of one evaluation.
type evalCtx struct {
	ev   *Event
	plan *hookPlan
	v    *Verdict

	// args has the event's value for each of the hook's args, nil for one
	// that was not captured.
	args []*Value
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
	if h.Kind == HookTracepoint {
		return fmt.Sprintf("spec.tracepoints[%d]", h.Index)
	}

	return fmt.Sprintf("spec.kprobes[%d]", h.Index)
}

func compileHook(p *Policy, h *Hook) (*hookPlan, error) {
	hp := &hookPlan{hook: h, calls: h.Calls}
	if len(hp.calls) == 0 && h.Call != "" {
		hp.calls = []string{h.Call}
	}

	for i, s := range h.Selectors {
		sp, err := compileSelector(p, h, i, s)
		if err != nil {
			return nil, err
		}

		hp.sels = append(hp.sels, sp)
	}

	return hp, nil
}

func compileSelector(p *Policy, h *Hook, i int, s *Selector) (*selPlan, error) {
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

	for j := range s.MatchBinaries {
		if err := add(compileBinary(base, "matchBinaries", s.MatchBinaries[j], j, false)); err != nil {
			return nil, err
		}
	}

	for j := range s.MatchParentBinaries {
		if err := add(compileBinary(base, "matchParentBinaries", s.MatchParentBinaries[j], j, true)); err != nil {
			return nil, err
		}
	}

	for j := range s.MatchArgs {
		if err := add(compileArgFilter(p, h, base, "matchArgs", j, s.MatchArgs[j], false)); err != nil {
			return nil, err
		}
	}

	for j := range s.MatchReturnArgs {
		if !h.Return {
			return nil, compileError(s.MatchReturnArgs[j].Pos, fmt.Sprintf("%s.matchReturnArgs[%d]", base, j),
				"matchReturnArgs needs a hook with return: true")
		}

		ck, err := compileArgFilter(p, h, base, "matchReturnArgs", j, s.MatchReturnArgs[j], true)
		if err != nil {
			return nil, err
		}

		sp.retChecks = append(sp.retChecks, ck)
	}

	return sp, nil
}

// findHook returns the plan of the hook ev belongs to. When several hooks
// match, the first wins and a note says so.
func (e *Evaluator) findHook(ev *Event, v *Verdict) *hookPlan {
	var found *hookPlan

	for _, hp := range e.hooks {
		if !hp.matches(ev) {
			continue
		}

		if found == nil {
			found = hp

			continue
		}

		v.Notes = append(v.Notes, fmt.Sprintf("%s also matches the event; only the first hook is evaluated", hookPath(hp.hook)))
	}

	if found == nil {
		v.Notes = append(v.Notes, "no hook of the policy matches the event")
	}

	return found
}

func (hp *hookPlan) matches(ev *Event) bool {
	h := hp.hook

	switch h.Kind {
	case HookTracepoint:
		if ev.Kind == EventKprobe {
			return false
		}

		return h.Subsystem == ev.Subsystem && h.Event == ev.Event
	default:
		if ev.Kind == EventTracepoint {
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
// args of type nop from its export, so a shorter event is matched without
// them.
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
		if a.Type == "nop" {
			continue
		}

		if j < len(ev.Args) {
			out[i] = &ev.Args[j]
			j++
		}
	}

	return out
}
