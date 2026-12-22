package tetragon

import (
	"path/filepath"
	"strings"
	"testing"
)

const usdtApp = "/usr/bin/app"

// pev builds a USDT event of a process running usdtApp.
func pev(path, provider, probe string, args ...Value) *Event {
	e := kev("", args...)
	e.Kind, e.Path, e.Provider, e.Probe = EventUSDT, path, provider, probe
	e.Process.Binary = usdtApp

	return e
}

func okUSDT(t *testing.T) *Policy {
	t.Helper()

	return parseUprobeExample(t, ReleaseLatest, filepath.Join("testdata", "parse", "ok-usdt.yaml"))
}

func TestParseUSDT(t *testing.T) {
	for _, rel := range Releases {
		p := parseUprobeExample(t, rel, filepath.Join("testdata", "parse", "ok-usdt.yaml"))

		if len(p.Spec.USDTs) != 1 || len(p.Diagnostics) != 0 {
			t.Fatalf("%s: usdts = %d, diagnostics = %v", rel, len(p.Spec.USDTs), p.Diagnostics)
		}

		h := p.Spec.USDTs[0]
		if h.Kind != HookUSDT || h.Path != usdtApp || h.Provider != "app" || h.Probe != "request" ||
			len(h.Args) != 2 || h.Args[1].Index != 7 || len(h.Selectors) != 1 || h.Message != "large request" || len(h.Tags) != 1 {
			t.Errorf("%s: hook = %+v", rel, h)
		}

		if hs := p.Hooks(); len(hs) != 1 || hs[0] != h {
			t.Errorf("%s: Hooks() = %v", rel, hs)
		}
	}
}

func TestEvaluateUSDT(t *testing.T) {
	small, big, seven := vUint(16), vUint(4<<20), vInt(7)

	tests := []struct {
		name string
		ev   *Event
		hook bool
		post bool
	}{
		{"large", pev(usdtApp, "app", "request", seven, big), true, true},
		{"small", pev(usdtApp, "app", "request", seven, small), true, false},
		{"other probe", pev(usdtApp, "app", "reply", seven, big), false, false},
		{"other provider", pev(usdtApp, "lib", "request", seven, big), false, false},
		{"other path", pev("/usr/bin/other", "app", "request", seven, big), false, false},
		{"other binary", func() *Event {
			e := pev(usdtApp, "app", "request", seven, big)
			e.Process.Binary = "/usr/bin/cat"

			return e
		}(), true, false},
		{"a uprobe of the same binary", uev(usdtApp, "request", seven, big), false, false},
		{"a kprobe", kev("request", seven, big), false, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v := evaluate(t, okUSDT(t), tc.ev)

			if (v.Hook != nil) != tc.hook || v.Posted != tc.post {
				t.Errorf("hook = %v, posted = %v; want %v, %v", v.Hook, v.Posted, tc.hook, tc.post)
			}
		})
	}
}

// TestUSDTEventOtherHooks checks that a USDT event reaches no hook of another
// kind.
func TestUSDTEventOtherHooks(t *testing.T) {
	p := policyOf("p", kprobe("", nil), tracepoint("", "", nil))

	if v := evaluate(t, p, pev(usdtApp, "app", "request")); v.Hook != nil {
		t.Errorf("a USDT event reached a %s", v.Hook.Kind)
	}
}

func TestExplainUSDT(t *testing.T) {
	var sb strings.Builder

	evaluate(t, okUSDT(t), pev(usdtApp, "app", "request", vInt(7), vUint(4<<20))).explain(&sb)

	golden(t, "usdt_request", sb.String())

	sb.Reset()

	evaluate(t, okUSDT(t), pev(usdtApp, "app", "reply")).explain(&sb)

	if got := sb.String(); !strings.Contains(got, "no hook matches USDT probe "+usdtApp+" app:reply") {
		t.Errorf("explain = %q", got)
	}
}

func TestCoverageUSDT(t *testing.T) {
	r := coverIt(t, okUSDT(t), pev(usdtApp, "app", "request", vInt(7), vUint(4<<20)))

	if hitsOf(t, r, "", "spec.usdts[0]", "usdt "+usdtApp+" app:request") != 1 {
		t.Error("the hook has no hit")
	}
}

func TestReadFixturesUSDT(t *testing.T) {
	set := readFixtureFile(t, "usdt.yaml")
	if len(set.Events) != 1 {
		t.Fatalf("got %d events", len(set.Events))
	}

	ev := set.Events[0]
	if ev.Kind != EventUSDT || ev.Path != usdtApp || ev.Provider != "app" || ev.Probe != "request" {
		t.Errorf("event = %+v", ev)
	}

	if v := evaluate(t, okUSDT(t), ev); v.Hook == nil || !v.Posted {
		t.Errorf("verdict = %+v", v)
	}

	for _, bad := range []string{
		"usdt: /bin/x", "usdt: /bin/x\n  probe: request", "usdt: /bin/x\n  probe: \":request\"",
		"usdt: \"\"\n  probe: \"a:b\"", "usdt: /bin/x\n  probe: \"a:b\"\n  uprobe: /bin/x", "kprobe: x\n  probe: \"a:b\"",
	} {
		doc := "apiVersion: tracing.maze.io/v1alpha1\nkind: TracingEvents\nevents:\n- process: {binary: /bin/x}\n  " + bad + "\n"
		if _, err := ReadFixtures([]byte(doc), "bad.yaml"); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

func TestDiffUSDT(t *testing.T) {
	b := okUSDT(t)
	b.Spec.USDTs[0].Selectors[0].MatchArgs[0].Values = []string{"4096"}

	r, err := Diff(okUSDT(t), b, DiffOptions{})
	if err != nil {
		t.Fatal(err)
	}

	if r.Same {
		t.Error("no difference found between policies with different limits")
	}

	c := okUSDT(t)
	c.Spec.USDTs[0].Provider = "lib"

	if r, err := Diff(okUSDT(t), c, DiffOptions{}); err != nil || r.Same {
		t.Errorf("other provider: %v, %+v", err, r)
	}

	if r, err := Diff(okUSDT(t), okUSDT(t), DiffOptions{}); err != nil || !r.Same {
		t.Errorf("same policy: %v, %+v", err, r)
	}
}
