package tetragon

import (
	"path/filepath"
	"strings"
	"testing"
)

func lsmHook(name string, args []Arg, sels ...*Selector) *Hook {
	for i, s := range sels {
		s.Index = i
	}

	return &Hook{Kind: HookLSM, Call: name, Calls: []string{name}, Args: args, Selectors: sels}
}

// lev builds an LSM event of a process running /usr/bin/cat.
func lev(hook string, args ...Value) *Event {
	e := kev(hook, args...)
	e.Kind = EventLSM

	return e
}

func parseLSMExample(t *testing.T, rel Release, name string) *Policy {
	t.Helper()

	ps, err := ParseFile(filepath.Join("testdata", "tetragon", string(rel), name), ParseOptions{Release: rel})
	if err != nil {
		t.Fatalf("%s %s: %v", rel, name, err)
	}

	if len(ps) != 1 {
		t.Fatalf("%s: %d policies", name, len(ps))
	}

	return ps[0]
}

func TestParseLSMExamples(t *testing.T) {
	for _, rel := range []Release{"v1.7.1", "v1.8.0"} {
		p := parseLSMExample(t, rel, "lsm_file_open.yaml")

		if len(p.Spec.LSMHooks) != 1 || len(p.Spec.Unsupported) != 0 {
			t.Fatalf("%s: hooks = %d, unsupported = %v", rel, len(p.Spec.LSMHooks), p.Spec.Unsupported)
		}

		h := p.Spec.LSMHooks[0]
		if h.Kind != HookLSM || h.Call != "file_open" || len(h.Calls) != 1 || h.Calls[0] != "file_open" || h.Index != 0 ||
			len(h.Args) != 1 || h.Args[0].Type != "file" || len(h.Selectors) != 1 {
			t.Errorf("%s: hook = %+v", rel, h)
		}

		if hs := p.Hooks(); len(hs) != 1 || hs[0] != h {
			t.Errorf("%s: Hooks() = %v", rel, hs)
		}

		bp := parseLSMExample(t, rel, "lsm_bprm_check.yaml")
		acts := bp.Spec.LSMHooks[0].Selectors[0].MatchActions

		if len(acts) != 2 || acts[0].Name != ActionOverride || acts[0].ArgError != -1 || acts[1].Name != ActionPost || !acts[1].ImaHash {
			t.Errorf("%s: bprm actions = %+v", rel, acts)
		}
	}
}

func TestEvaluateLSM(t *testing.T) {
	p := parseLSMExample(t, "v1.8.0", "lsm_file_open.yaml")

	e, err := NewEvaluator(p)
	if err != nil {
		t.Fatal(err)
	}

	hit := func(binary, path string) *Event {
		ev := lev("file_open", vPath(path))
		ev.Process.Binary = binary

		return ev
	}

	tests := []struct {
		name string
		ev   *Event
		hook bool
		post bool
	}{
		{"matching binary and path", hit("/usr/bin/cat", "/etc/shadow"), true, true},
		{"other path", hit("/usr/bin/cat", "/etc/hosts"), true, false},
		{"other binary", hit("/usr/bin/less", "/etc/shadow"), true, false},
		{"other hook", lev("bprm_check_security", vPath("/etc/shadow")), false, false},
		{"a kprobe of the same name", kev("file_open", vPath("/etc/shadow")), false, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v, err := e.Evaluate(tc.ev)
			if err != nil {
				t.Fatal(err)
			}

			if (v.Hook != nil) != tc.hook || v.Posted != tc.post {
				t.Errorf("hook = %v, posted = %v; want %v, %v", v.Hook, v.Posted, tc.hook, tc.post)
			}

			if v.Hook != nil && v.Hook.Kind != HookLSM {
				t.Errorf("hook kind = %s", v.Hook.Kind)
			}
		})
	}
}

func TestEvaluateLSMOverride(t *testing.T) {
	for _, rel := range []Release{"v1.7.1", "v1.8.0"} {
		p := parseLSMExample(t, rel, "lsm_bprm_check.yaml")

		ev := lev("bprm_check_security", vPath("/usr/bin/x/contrib/tester-progs/nop"))
		ev.Process.Binary = "/usr/bin/bash"

		v := evaluate(t, p, ev)
		if !v.Posted || !v.Override || v.Errno != -1 || v.Action != ActionPost {
			t.Errorf("%s: verdict = %+v", rel, v)
		}

		var found bool

		for _, n := range v.Notes {
			found = found || strings.Contains(n, "IMA")
		}

		if !found {
			t.Errorf("%s: no note about imaHash: %v", rel, v.Notes)
		}

		// monitor mode reports and does not enforce.
		p.Spec.Options = []Option{{Name: "policy-mode", Value: "monitor"}}

		if v := evaluate(t, p, ev); v.Override {
			t.Errorf("%s: Override enforced in monitor mode", rel)
		}
	}
}

func TestEvaluateLSMNoSelectors(t *testing.T) {
	p := policyOf("p", lsmHook("file_open", nil))

	if v := evaluate(t, p, lev("file_open")); !v.Posted || v.Hook == nil {
		t.Errorf("verdict = %+v", v)
	}
}

func TestExplainLSM(t *testing.T) {
	p := parseLSMExample(t, "v1.8.0", "lsm_file_open.yaml")

	var sb strings.Builder

	evaluate(t, p, lev("file_open", vPath("/etc/shadow"))).explain(&sb)

	golden(t, "lsm_file_open", sb.String())

	sb.Reset()

	evaluate(t, p, lev("task_alloc")).explain(&sb)

	if got := sb.String(); !strings.Contains(got, "no hook matches LSM hook task_alloc") {
		t.Errorf("explain = %q", got)
	}
}

func TestCoverageLSM(t *testing.T) {
	p := parseLSMExample(t, "v1.8.0", "lsm_file_open.yaml")
	ev := lev("file_open", vPath("/etc/shadow"))

	r := coverIt(t, p, ev)
	base := "spec.lsmhooks[0]"

	if hitsOf(t, r, "", base, "lsm file_open") != 1 {
		t.Error("the hook has no hit")
	}

	if hitsOf(t, r, "", base+".selectors[0].matchArgs[0].values[1]", "") != 1 {
		t.Error("the value /etc/shadow has no hit")
	}

	if hitsOf(t, r, "", base+".selectors[0].matchArgs[0].values[0]", "") != 0 {
		t.Error("the value /etc/passwd has a hit")
	}
}

func TestReadFixturesLSM(t *testing.T) {
	set := readFixtureFile(t, "lsm.yaml")
	if len(set.Events) != 1 {
		t.Fatalf("got %d events", len(set.Events))
	}

	ev := set.Events[0]
	if ev.Kind != EventLSM || ev.Function != "file_open" {
		t.Errorf("event = %+v", ev)
	}

	p := parseLSMExample(t, "v1.8.0", "lsm_file_open.yaml")

	if v := evaluate(t, p, ev); v.Hook == nil || v.Hook.Kind != HookLSM {
		t.Errorf("verdict = %+v", v)
	}

	for _, bad := range []string{"lsm: file_open\n  kprobe: x", "lsm: \"\""} {
		doc := "apiVersion: tracing.maze.io/v1alpha1\nkind: TracingEvents\nevents:\n- process: {binary: /bin/x}\n  " + bad + "\n"
		if _, err := ReadFixtures([]byte(doc), "bad.yaml"); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

func TestReadExportLSM(t *testing.T) {
	set := readExportFile(t, "lsm_file_open.jsonl")
	if len(set.Events) != 1 {
		t.Fatalf("got %d events", len(set.Events))
	}

	ev := set.Events[0]
	if ev.Kind != EventLSM || ev.Function != "file_open" || len(ev.Args) != 1 || ev.Args[0].Str != "/etc/shadow" ||
		ev.Observed == nil || ev.Observed.PolicyName != "lsm-file-open" || ev.Parent == nil || ev.Parent.Binary != "/usr/bin/bash" {
		t.Errorf("event = %+v", ev)
	}

	p := parseLSMExample(t, "v1.8.0", "lsm_file_open.yaml")

	if v := evaluate(t, p, ev); !v.Posted || v.Hook == nil {
		t.Errorf("verdict = %+v", v)
	}
}

func TestDiffLSM(t *testing.T) {
	a := parseLSMExample(t, "v1.8.0", "lsm_file_open.yaml")
	b := parseLSMExample(t, "v1.8.0", "lsm_file_open.yaml")
	b.Spec.LSMHooks[0].Selectors[0].MatchBinaries[0].Values = []string{"/usr/bin/less"}

	r, err := Diff(a, b, DiffOptions{})
	if err != nil {
		t.Fatal(err)
	}

	if r.Same {
		t.Error("no difference found between policies with different binaries")
	}
}
