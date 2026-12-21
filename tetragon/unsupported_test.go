package tetragon

import (
	"slices"
	"strings"
	"testing"
)

// notesOf parses doc for rel, evaluates the event of its first hook and returns
// the notes of the verdict.
func notesOf(t *testing.T, doc string, rel Release, ev *Event) []string {
	t.Helper()

	ps, err := Parse([]byte(doc), ParseOptions{Release: rel})
	if err != nil {
		t.Fatal(err)
	}

	e, err := NewEvaluator(ps[0])
	if err != nil {
		t.Fatal(err)
	}

	v, err := e.Evaluate(ev)
	if err != nil {
		t.Fatal(err)
	}

	if v.Hook == nil {
		t.Fatal("no hook matches the event")
	}

	return v.Notes
}

const uprobeDoc = `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata: {name: x}
spec:
  uprobes:
  - path: /bin/bash
    symbols: [readline]
`

// TestUprobeNotEvaluated checks that a uprobe field with no part in the verdict
// is never passed over in silence: the verdict and the diff both name it.
func TestUprobeNotEvaluated(t *testing.T) {
	ev := func() *Event { return &Event{Kind: EventUprobe, Path: "/bin/bash", Symbol: "readline"} }

	for name, field := range map[string]string{
		"data":          "data: [{index: 0, type: int}]",
		"btfPath":       "btfPath: /tmp/bash.btf",
		"binaryDigests": `binaryDigests: ["sha256:00"]`,
		"ignore":        "ignore: {digestVerificationFailure: true}",
	} {
		t.Run(name, func(t *testing.T) {
			doc := uprobeDoc + "    " + field + "\n"

			if notes := notesOf(t, doc, ReleaseLatest, ev()); !slices.ContainsFunc(notes, func(n string) bool {
				return strings.Contains(n, "the hook has "+name+", which is not evaluated")
			}) {
				t.Errorf("no note on %s: %q", name, notes)
			}

			a, err := Parse([]byte(uprobeDoc), ParseOptions{})
			if err != nil {
				t.Fatal(err)
			}

			b, err := Parse([]byte(doc), ParseOptions{})
			if err != nil {
				t.Fatal(err)
			}

			r, err := Diff(a[0], b[0], DiffOptions{})
			if err != nil {
				t.Fatal(err)
			}

			if !slices.ContainsFunc(r.SkippedDims, func(s string) bool { return strings.Contains(s, name+" is not evaluated") }) {
				t.Errorf("the diff does not name %s: %q", name, r.SkippedDims)
			}
		})
	}

	if notes := notesOf(t, uprobeDoc, ReleaseLatest, ev()); len(notes) > 0 {
		t.Errorf("notes on a uprobe without such fields: %q", notes)
	}
}

func TestFdActionsNotEvaluated(t *testing.T) {
	for _, rel := range []Release{ReleaseV170, ReleasePrevious} {
		for _, action := range []string{"FollowFD", "UnfollowFD", "CopyFD"} {
			doc := `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata: {name: x}
spec:
  kprobes:
  - call: fd_install
    syscall: false
    args: [{index: 0, type: int}, {index: 1, type: file}]
    selectors:
    - matchActions: [{action: ` + action + `, argFd: 0, argName: 1}]
`

			if notes := notesOf(t, doc, rel, &Event{Kind: EventKprobe, Function: "fd_install"}); !slices.ContainsFunc(notes, func(n string) bool {
				return strings.Contains(n, "which is not evaluated; a later match on an fd argument")
			}) {
				t.Errorf("%s %s: no note: %q", rel, action, notes)
			}
		}
	}
}

// TestUnknownVerdict checks that a part of the policy that is not evaluated and
// can keep a hook from acting never leaves a verdict that looks known.
func TestUnknownVerdict(t *testing.T) {
	const head = `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata: {name: x}
spec:
`

	const uprobe = `  uprobes:
  - path: /bin/bash
    symbols: [readline]
    args: [{index: 0, type: int}]
    binaryDigests: ["sha256:00"]
    ignore: {digestVerificationFailure: true}
    selectors:
    - matchArgs: [{index: 0, operator: Equal, values: ["1"]}]
      matchActions: [{action: Sigkill}]
`

	const kprobe = `  kprobes:
  - call: fn
    syscall: false
    args: [{index: 0, type: int}]
    selectors:
    - matchArgs: [{index: 0, operator: Equal, values: ["1"]}]
      matchActions: [{action: Sigkill}]
`

	for _, tc := range []struct {
		name, doc, why string
		kind           EventKind
	}{
		{"binaryDigests", head + uprobe, "binaryDigests", EventUprobe},
		{"hostSelector", head + "  hostSelector: {}\n" + kprobe, "spec.hostSelector", EventKprobe},
		{"nodeSelector", head + "  nodeSelector: {}\n" + kprobe, "spec.nodeSelector", EventKprobe},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ps, err := Parse([]byte(tc.doc), ParseOptions{AllowUnsupported: true})
			if err != nil {
				t.Fatal(err)
			}

			ev := func(arg int64) *Event {
				return &Event{Kind: tc.kind, Function: "fn", Path: "/bin/bash", Symbol: "readline", Args: []Value{vInt(arg)}}
			}

			v := evaluate(t, ps[0], ev(1))
			if len(v.Unknown) != 1 || !strings.Contains(v.Unknown[0], tc.why) {
				t.Errorf("unknown: %q", v.Unknown)
			}

			if v.Posted || v.Killed || v.Signal != 0 || v.Selector != -1 || v.Action != "" || len(v.Actions) > 0 {
				t.Errorf("an unknown verdict has results: %+v", v)
			}

			// No selector matches, so the hook does nothing in either case.
			if v := evaluate(t, ps[0], ev(2)); len(v.Unknown) > 0 || v.Hook == nil || v.Posted {
				t.Errorf("hook %v unknown %q posted %v", v.Hook, v.Unknown, v.Posted)
			}

			r, err := Diff(ps[0], ps[0], DiffOptions{})
			if err != nil {
				t.Fatal(err)
			}

			if r.Same || r.Undecided == 0 || len(r.Counterexamples) > 0 {
				t.Errorf("same %v undecided %d counterexamples %d", r.Same, r.Undecided, len(r.Counterexamples))
			}
		})
	}
}

func TestEvaluatePicksUnknown(t *testing.T) {
	p := policyOf("p",
		kprobe("fn", []Arg{arg(0, "int")}, argSel(nil, af(0, OpEqual, "2"))),
		kprobe("fn", []Arg{arg(0, "int")}, &Selector{Unsupported: []string{"matchCEL"}}),
	)

	// The first hook posts, whatever the second does.
	if v := evaluate(t, p, kev("fn", vInt(2))); !v.Posted || len(v.Unknown) > 0 || !hasNote(v, "posted: unknown") {
		t.Errorf("posted %v unknown %q notes %q", v.Posted, v.Unknown, v.Notes)
	}

	if v := evaluate(t, p, kev("fn", vInt(1))); len(v.Unknown) == 0 {
		t.Errorf("a silent hook hides the unknown one: %+v", v)
	}
}
