package tetragon

import (
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata/eval")

// arg builds a hook argument.
func arg(index uint32, typ string) Arg { return Arg{Index: index, Type: typ} }

// af builds an argument filter on the argument with the given index.
func af(index uint32, op Operator, values ...string) ArgFilter {
	return ArgFilter{Index: index, Operator: op, Values: values}
}

// kprobe builds a kprobe hook.
func kprobe(call string, args []Arg, sels ...*Selector) *Hook {
	for i, s := range sels {
		s.Index = i
	}

	return &Hook{Kind: HookKprobe, Call: call, Calls: []string{call}, Args: args, Selectors: sels}
}

// tracepoint builds a tracepoint hook.
func tracepoint(subsys, event string, args []Arg, sels ...*Selector) *Hook {
	for i, s := range sels {
		s.Index = i
	}

	return &Hook{Kind: HookTracepoint, Subsystem: subsys, Event: event, Args: args, Selectors: sels}
}

// policyOf builds a policy of hooks.
func policyOf(name string, hooks ...*Hook) *Policy {
	p := &Policy{Name: name, Release: ReleaseLatest}

	for _, h := range hooks {
		switch h.Kind {
		case HookTracepoint:
			h.Index = len(p.Spec.Tracepoints)
			p.Spec.Tracepoints = append(p.Spec.Tracepoints, h)
		case HookLSM:
			h.Index = len(p.Spec.LSMHooks)
			p.Spec.LSMHooks = append(p.Spec.LSMHooks, h)
		default:
			h.Index = len(p.Spec.KProbes)
			p.Spec.KProbes = append(p.Spec.KProbes, h)
		}
	}

	return p
}

// argSel builds a selector with matchArgs and actions.
func argSel(actions []Action, filters ...ArgFilter) *Selector {
	return &Selector{MatchArgs: filters, MatchActions: actions}
}

func act(n ActionName) Action { return Action{Name: n, Written: string(n)} }

func vInt(i int64) Value      { return Value{Kind: ValueInt, Int: i} }
func vUint(u uint64) Value    { return Value{Kind: ValueUint, Uint: u} }
func vStr(s string) Value     { return Value{Kind: ValueString, Str: s} }
func vPath(s string) Value    { return Value{Kind: ValuePath, Str: s} }
func vBytes(b string) Value   { return Value{Kind: ValueBytes, Bytes: []byte(b)} }
func vSock(s Sock) Value      { return Value{Kind: ValueSock, Sock: &s} }
func vCaps(c ...string) Value { return Value{Kind: ValueCaps, Caps: &Capabilities{Effective: c}} }

// kev builds a kprobe event of a process running /usr/bin/cat.
func kev(fn string, args ...Value) *Event {
	return &Event{
		Kind:     EventKprobe,
		Function: fn,
		Args:     args,
		Process:  Process{PID: 100, NSPID: 7, Binary: "/usr/bin/cat", CapsKnown: true},
	}
}

func tev(subsys, event string, args ...Value) *Event {
	e := kev("", args...)
	e.Kind, e.Subsystem, e.Event = EventTracepoint, subsys, event

	return e
}

// evaluate builds the evaluator of p and evaluates ev.
func evaluate(t *testing.T, p *Policy, ev *Event) *Verdict {
	t.Helper()

	e, err := NewEvaluator(p)
	if err != nil {
		t.Fatalf("NewEvaluator: %v", err)
	}

	v, err := e.Evaluate(ev)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}

	return v
}

// oneArg evaluates a single-selector policy with one filter on arg 0 of
// type typ and reports whether the selector matched.
func oneArg(t *testing.T, typ string, f ArgFilter, obs Value) *Verdict {
	t.Helper()

	p := policyOf("p", kprobe("fn", []Arg{arg(0, typ)}, argSel(nil, f)))

	return evaluate(t, p, kev("fn", obs))
}

func golden(t *testing.T, name, got string) {
	t.Helper()

	path := filepath.Join("testdata", "eval", name+".golden")

	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update)", err)
	}

	if string(want) != got {
		t.Errorf("explain output differs from %s:\n--- got\n%s--- want\n%s", path, got, want)
	}
}

// isUnknown reports whether v is unknown for a reason that contains part.
func isUnknown(v *Verdict, part string) bool {
	return slices.ContainsFunc(v.Unknown, func(why string) bool { return strings.Contains(why, part) })
}
