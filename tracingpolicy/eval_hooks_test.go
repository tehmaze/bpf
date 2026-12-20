package tracingpolicy

import (
	"os"
	"testing"
)

// TestEvaluateSeveralHooks checks a recording of the real agent: two kprobes
// on security_file_open, one with Sigkill and one with Override. Each event
// comes from the hook whose selector matched.
func TestEvaluateSeveralHooks(t *testing.T) {
	ps, err := ParseFile("../internal/tetragonvm/testdata/smoke/policy.yaml", ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}

	f, err := os.Open("../internal/tetragonvm/testdata/smoke/recorded/export.json")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	set, err := ReadExport(f, "export.json")
	if err != nil {
		t.Fatal(err)
	}

	ev, err := NewEvaluator(ps[0])
	if err != nil {
		t.Fatal(err)
	}

	want := map[string]ActionName{
		"KPROBE_ACTION_SIGKILL":  ActionSigkill,
		"KPROBE_ACTION_OVERRIDE": ActionOverride,
	}

	if len(set.Events) != 2 {
		t.Fatalf("got %d events, want 2", len(set.Events))
	}

	for _, e := range set.Events {
		v, err := ev.Evaluate(e)
		if err != nil {
			t.Fatal(err)
		}

		if !v.Posted || v.Action != want[e.Observed.Action] {
			t.Errorf("%s: verdict posted=%v action=%s, agent reported %s", e.Args[0].Str, v.Posted, v.Action, e.Observed.Action)
		}

		all, err := ev.EvaluateAll(e)
		if err != nil {
			t.Fatal(err)
		}

		if len(all) != 2 {
			t.Errorf("%s: EvaluateAll gave %d verdicts, want 2", e.Args[0].Str, len(all))
		}
	}
}
