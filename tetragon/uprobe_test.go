package tetragon

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// uev builds a uprobe event of a process running /usr/bin/bash.
func uev(path, symbol string, args ...Value) *Event {
	e := kev("", args...)
	e.Kind, e.Path, e.Symbol = EventUprobe, path, symbol
	e.Process.Binary = "/usr/bin/bash"

	return e
}

const libc = "/lib/x86_64-linux-gnu/libc.so.6"

func parseUprobeExample(t *testing.T, rel Release, name string) *Policy {
	t.Helper()

	ps, err := ParseFile(name, ParseOptions{Release: rel})
	if err != nil {
		t.Fatalf("%s %s: %v", rel, name, err)
	}

	if len(ps) != 1 {
		t.Fatalf("%s: %d policies", name, len(ps))
	}

	return ps[0]
}

func okUprobe(t *testing.T) *Policy {
	t.Helper()

	return parseUprobeExample(t, "v1.8.0", filepath.Join("testdata", "parse", "ok-uprobe.yaml"))
}

func TestParseUprobeExamples(t *testing.T) {
	for _, rel := range []Release{"v1.7.1", "v1.8.0"} {
		for _, name := range []string{"uprobe.yaml", "uprobe-pid.yaml", "uprobe-binaries.yaml", "uprobe-host.yaml"} {
			p := parseUprobeExample(t, rel, filepath.Join("testdata", "tetragon", string(rel), name))

			if len(p.Spec.UProbes) != 1 || len(p.Spec.Unsupported) != 0 {
				t.Fatalf("%s %s: uprobes = %d, unsupported = %v", rel, name, len(p.Spec.UProbes), p.Spec.Unsupported)
			}

			if h := p.Spec.UProbes[0]; h.Kind != HookUprobe || h.Path == "" || len(h.Symbols) == 0 || h.Index != 0 {
				t.Errorf("%s %s: hook = %+v", rel, name, h)
			}
		}

		p := parseUprobeExample(t, rel, filepath.Join("testdata", "tetragon", string(rel), "uprobe.yaml"))
		h := p.Spec.UProbes[0]

		if h.Path != "/bin/bash" || len(h.Symbols) != 2 || h.Symbols[0] != "readline" || h.Symbols[1] != "main" {
			t.Errorf("%s: hook = %+v", rel, h)
		}

		if hs := p.Hooks(); len(hs) != 1 || hs[0] != h {
			t.Errorf("%s: Hooks() = %v", rel, hs)
		}
	}
}

func TestParseUprobeFields(t *testing.T) {
	p := parseUprobeExample(t, "v1.8.0", filepath.Join("testdata", "parse", "ok-uprobe-offsets.yaml"))
	h := p.Spec.UProbes[0]

	if len(h.Offsets) != 2 || h.Offsets[0] != 4660 || len(h.RefCtrOffsets) != 2 || len(h.Addrs) != 1 || h.Addrs[0] != 0x401000 {
		t.Errorf("hook = %+v", h)
	}

	p = parseUprobeExample(t, "v1.8.0", filepath.Join("testdata", "parse", "ok-uprobe-set.yaml"))
	acts := p.Spec.UProbes[0].Selectors[0].MatchActions

	if len(acts) != 2 || acts[0].Name != ActionSet || acts[0].ArgIndex != 0 || acts[0].ArgValue != 1 ||
		len(acts[1].ArgRegs) != 1 || acts[1].ArgRegs[0] != "rax=1" {
		t.Errorf("actions = %+v", acts)
	}

	if !slices.ContainsFunc(p.Diagnostics, func(d Diagnostic) bool { return strings.Contains(d.Message, "it is ignored on Set") }) {
		t.Errorf("no warning about argRegs on a Set: %v", p.Diagnostics)
	}
}

func TestParseUprobeRelease(t *testing.T) {
	doc := `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata: {name: x}
spec:
  uprobes:
  - path: /bin/bash
    symbols: [readline]
    selectors:
    - matchActions:
      - {action: Set, argNewSymbol: other}
`

	if _, err := Parse([]byte(doc), ParseOptions{Release: "v1.8.0"}); err != nil {
		t.Errorf("v1.8.0: %v", err)
	}

	if _, err := Parse([]byte(doc), ParseOptions{Release: "v1.7.1"}); err == nil {
		t.Error("v1.7.1 accepted argNewSymbol")
	}

	override := strings.Replace(doc, "{action: Set, argNewSymbol: other}", "{action: Override, argError: -1}", 1)

	// Override on a uprobe warns, release-independently, that it needs the
	// kernel's register-change support (recorded: Tetragon v1.7.1 and v1.8.0
	// both reject it on a 6.12 kernel without uprobe_regs_change).
	for _, rel := range []Release{"v1.7.1", "v1.8.0"} {
		ps, err := Parse([]byte(override), ParseOptions{Release: rel})
		if err != nil {
			t.Fatalf("%s override: %v", rel, err)
		}

		var found bool

		for _, d := range ps[0].Diagnostics {
			found = found || strings.Contains(d.Message, "register-change support")
		}

		if !found {
			t.Errorf("%s: no warning about Override on a uprobe: %v", rel, ps[0].Diagnostics)
		}
	}
}

func TestEvaluateUprobe(t *testing.T) {
	e, err := NewEvaluator(okUprobe(t))
	if err != nil {
		t.Fatal(err)
	}

	big, small := vUint(4<<20), vUint(16)

	tests := []struct {
		name string
		ev   *Event
		hook bool
		post bool
	}{
		{"big malloc", uev(libc, "malloc", big), true, true},
		{"second symbol", uev(libc, "free", big), true, true},
		{"small malloc", uev(libc, "malloc", small), true, false},
		{"other symbol", uev(libc, "calloc", big), false, false},
		{"other path", uev("/lib/other.so", "malloc", big), false, false},
		{"other binary", func() *Event { e := uev(libc, "malloc", big); e.Process.Binary = "/usr/bin/cat"; return e }(), true, false},
		{"a kprobe of the same name", kev("malloc", big), false, false},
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

			if v.Hook != nil && v.Hook.Kind != HookUprobe {
				t.Errorf("hook kind = %s", v.Hook.Kind)
			}
		})
	}
}

func TestEvaluateUprobeByOffset(t *testing.T) {
	p := parseUprobeExample(t, "v1.8.0", filepath.Join("testdata", "parse", "ok-uprobe-offsets.yaml"))

	if v := evaluate(t, p, uev("/usr/bin/bash", "")); v.Hook == nil || !v.Posted {
		t.Errorf("verdict = %+v", v)
	}

	if v := evaluate(t, p, uev("/usr/bin/bash", "readline")); v.Hook == nil {
		t.Error("an offset probe ignores the symbol of the event")
	}
}

func TestEvaluateUprobeKprobeIsolation(t *testing.T) {
	p := policyOf("p", kprobe("malloc", nil), tracepoint("a", "b", nil))

	if v := evaluate(t, p, uev(libc, "malloc")); v.Hook != nil {
		t.Errorf("a uprobe event reached %s", v.Hook.Kind)
	}
}

func TestEvaluateUprobeSet(t *testing.T) {
	p := parseUprobeExample(t, "v1.8.0", filepath.Join("testdata", "parse", "ok-uprobe-set.yaml"))

	v := evaluate(t, p, uev("/bin/bash", "readline", vStr("x")))

	var found bool

	for _, n := range v.Notes {
		found = found || strings.Contains(n, "Set writes")
	}

	if !found || !v.Posted {
		t.Errorf("verdict = %+v", v)
	}
}

func TestExplainUprobe(t *testing.T) {
	p := okUprobe(t)

	var sb strings.Builder

	evaluate(t, p, uev(libc, "malloc", vUint(4<<20))).explain(&sb)

	golden(t, "uprobe_malloc", sb.String())

	sb.Reset()

	evaluate(t, p, uev(libc, "calloc")).explain(&sb)

	if got := sb.String(); !strings.Contains(got, "no hook matches uprobe "+libc+" calloc") {
		t.Errorf("explain = %q", got)
	}
}

func TestCoverageUprobe(t *testing.T) {
	p := okUprobe(t)
	r := coverIt(t, p, uev(libc, "malloc", vUint(4<<20)))

	if hitsOf(t, r, "", "spec.uprobes[0]", "uprobe "+libc+" malloc,free") != 1 {
		t.Error("the hook has no hit")
	}
}

func TestReadFixturesUprobe(t *testing.T) {
	set := readFixtureFile(t, "uprobe.yaml")
	if len(set.Events) != 1 {
		t.Fatalf("got %d events", len(set.Events))
	}

	ev := set.Events[0]
	if ev.Kind != EventUprobe || ev.Path != libc || ev.Symbol != "malloc" {
		t.Errorf("event = %+v", ev)
	}

	if v := evaluate(t, okUprobe(t), ev); v.Hook == nil || !v.Posted {
		t.Errorf("verdict = %+v", v)
	}

	for _, bad := range []string{"uprobe: /bin/x\n  kprobe: x", "uprobe: \"\"", "kprobe: x\n  symbol: y"} {
		doc := "apiVersion: tracing.maze.io/v1alpha1\nkind: TracingEvents\nevents:\n- process: {binary: /bin/x}\n  " + bad + "\n"
		if _, err := ReadFixtures([]byte(doc), "bad.yaml"); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

func TestReadExportUprobe(t *testing.T) {
	set := readExportFile(t, "uprobe_malloc.jsonl")
	if len(set.Events) != 1 {
		t.Fatalf("got %d events", len(set.Events))
	}

	ev := set.Events[0]
	if ev.Kind != EventUprobe || ev.Path != libc || ev.Symbol != "malloc" || len(ev.Args) != 1 ||
		ev.Observed == nil || ev.Observed.PolicyName != "uprobe-malloc" || ev.Parent == nil || ev.Parent.Binary != "/usr/bin/su" {
		t.Errorf("event = %+v", ev)
	}

	if v := evaluate(t, okUprobe(t), ev); !v.Posted || v.Hook == nil {
		t.Errorf("verdict = %+v", v)
	}
}

func TestDiffUprobe(t *testing.T) {
	a, b := okUprobe(t), okUprobe(t)
	b.Spec.UProbes[0].Selectors[0].MatchBinaries[0].Values = []string{"/usr/bin/zsh"}

	r, err := Diff(a, b, DiffOptions{})
	if err != nil {
		t.Fatal(err)
	}

	if r.Same {
		t.Error("no difference found between policies with different binaries")
	}

	if r, err := Diff(a, okUprobe(t), DiffOptions{}); err != nil || !r.Same {
		t.Errorf("same policy: %v, %+v", err, r)
	}
}
