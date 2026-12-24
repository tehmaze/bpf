package tetragon

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The oracle corpus under testdata/oracle holds what the real Tetragon agent
// exported for a policy and a scripted workload (see its README); the one
// under testdata/oracle-arm64 holds the same for an arm64 guest, where the
// syscall hooks report __arm64_sys_* symbols, and the one under
// testdata/oracle-el9 for the kernel of an EL9 distribution. Every event
// the agent posted must have a hook whose verdict posts it with the same
// action, and every policy the agent refused must be refused here too.

// oracleKnown lists cases where the evaluator is known to differ from the
// agent, with why. They are checked to still differ, so a fix shows up.
var oracleKnown = map[string]string{
	"v1.7.1/usdt-two-string-filters":  "the later string filter replaced the earlier one; the verdict is unknown",
	"el9/v1.7.0/syscall-i386-greater": el9SyscallIndex,
	"el9/v1.7.0/tracepoint-long-auto": el9SyscallIndex,
}

// el9SyscallIndex is why the raw_syscalls cases differ on EL9: the agent
// compares what it reads at the index the policy gives, which is not the system
// call number there. The evaluator compares the number, or what the export
// shows of it.
const el9SyscallIndex = "EL9 has the field common_preempt_lazy_count in front of the fields of a tracepoint, so index 4 of raw_syscalls/sys_enter is that field and the system call number is index 5"

// usdtBinary matches a refusal because of the binary of a USDT probe.
var usdtBinary = regexp.MustCompile(`failed to configure usdt .*(, argument index [0-9]+ out of bounds|is not 'deref' type)`)

// agentArg reports whether the case's scenario passed flag to the agent.
func agentArg(t *testing.T, dir, flag string) bool {
	t.Helper()

	b, err := os.ReadFile(filepath.Join(dir, "scenario.yaml"))
	if err != nil {
		t.Fatal(err)
	}

	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "agent_args:") && strings.Contains(line, flag) {
			return true
		}
	}

	return false
}

// noKprobeMulti reports whether the agent of the case attached the kprobes one
// by one: it was told to, or the guest is the arm64 one, whose 6.12 kernel has no
// kprobe-multi. The arm64 cases on 6.18 have no kprobes.
func noKprobeMulti(t *testing.T, dir string) bool {
	t.Helper()

	return strings.Contains(filepath.ToSlash(dir), "oracle-arm64/") || agentArg(t, dir, "--disable-kprobe-multi")
}

// oracleOptions are the options of the agent of the case. On arm64 the agent
// attaches uprobes one by one as well.
func oracleOptions(t *testing.T, dir string) EvalOptions {
	t.Helper()

	return EvalOptions{
		NoKprobeMulti: noKprobeMulti(t, dir),
		NoUprobeMulti: strings.Contains(filepath.ToSlash(dir), "oracle-arm64/") || agentArg(t, dir, "--disable-uprobe-multi"),
	}
}

func TestOracleCorpus(t *testing.T) {
	cases, err := filepath.Glob("testdata/oracle/v*/*/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}

	if len(cases) == 0 {
		t.Fatal("no oracle cases")
	}

	arm, err := filepath.Glob("testdata/oracle-arm64/v*/*/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}

	if len(arm) == 0 {
		t.Fatal("no arm64 oracle cases")
	}

	el9, err := filepath.Glob("testdata/oracle-el9/v*/*/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}

	if len(el9) == 0 {
		t.Fatal("no EL9 oracle cases")
	}

	cases = append(cases, arm...)
	cases = append(cases, el9...)

	for _, pf := range cases {
		dir := filepath.Dir(pf)
		rel := Release(filepath.Base(filepath.Dir(dir)))
		name := string(rel) + "/" + filepath.Base(dir)

		switch {
		case strings.Contains(pf, "oracle-arm64"):
			name = "arm64/" + name
		case strings.Contains(pf, "oracle-el9"):
			name = "el9/" + name
		}

		t.Run(name, func(t *testing.T) {
			diffs := oracleCase(t, dir, rel)

			why, known := oracleKnown[name]
			switch {
			case known && len(diffs) == 0:
				t.Errorf("listed as a known difference (%s), but the evaluator now agrees with the agent", why)
			case !known:
				for _, d := range diffs {
					t.Error(d)
				}
			}
		})
	}
}

// oracleCase returns how the evaluator disagrees with the agent on one case.
func oracleCase(t *testing.T, dir string, rel Release) []string {
	t.Helper()

	refused := false
	if _, err := os.Stat(filepath.Join(dir, "refusal.txt")); err == nil {
		refused = true
	}

	ps, err := ParseFile(filepath.Join(dir, "policy.yaml"), ParseOptions{Release: rel})

	var ev *Evaluator
	if err == nil {
		ev, err = NewEvaluatorOptions(ps[0], oracleOptions(t, dir))
	}

	if refused && err == nil {
		b, rerr := os.ReadFile(filepath.Join(dir, "refusal.txt"))
		if rerr != nil {
			t.Fatal(rerr)
		}

		// What the binary of a USDT probe has is not in the policy. Lint checks
		// it: see TestLintUSDTOracle in internal/harness/tetragonvm.
		if usdtBinary.Match(b) {
			return nil
		}
	}

	switch {
	case refused && err == nil:
		return []string{"the agent refused the policy, but it parses and compiles here"}
	case refused:
		return nil
	case err != nil:
		return []string{fmt.Sprintf("the agent loaded the policy, but here: %v", err)}
	}

	set := readOracleExport(t, dir)

	var diffs []string

	// The agent updates the baseline of the changes filters as it posts
	// events, so the events are evaluated in its order.
	sess := NewSession()

	for _, e := range set.Events {
		if e.Observed == nil || e.Observed.PolicyName != ps[0].Name {
			continue
		}

		want, ok := ExportAction(e.Observed.Action)
		if !ok {
			want = ActionPost
		}

		vs, err := ev.EvaluateAllIn(sess, e)
		if err != nil {
			t.Fatal(err)
		}

		var got []string

		match := false

		for _, v := range vs {
			act := v.Action
			if act == "" && v.Posted {
				act = ActionPost
			}

			if v.Posted && act == want {
				match = true
			}

			hook := "no hook"
			if v.Hook != nil {
				hook = fmt.Sprintf("hook %d", v.Hook.Index)
			}

			got = append(got, fmt.Sprintf("%s: posted=%v action=%s", hook, v.Posted, act))
		}

		if !match {
			diffs = append(diffs, fmt.Sprintf("%s: %s pid %d %s: agent posted %s; evaluator: %s",
				e.Pos, eventWhat(e), e.Process.PID, e.Process.Binary, want, strings.Join(got, "; ")))
		}
	}

	return diffs
}

func eventWhat(e *Event) string {
	s := e.Function
	if e.Kind == EventTracepoint {
		s = e.Subsystem + "/" + e.Event
	}

	if len(e.Args) > 0 && e.Args[0].Str != "" {
		s += " " + e.Args[0].Str
	}

	return s
}

// readOracleExport reads the export.json of a corpus case, and the
// current.jsonl next to it when there is one.
func readOracleExport(t *testing.T, dir string) *EventSet {
	t.Helper()

	f, err := os.Open(filepath.Join(dir, "export.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	set, err := ReadExport(f, filepath.Join(dir, "export.json"))
	if err != nil {
		t.Fatal(err)
	}

	cf, err := os.Open(filepath.Join(dir, "current.jsonl"))

	switch {
	case errors.Is(err, os.ErrNotExist):
		return set
	case err != nil:
		t.Fatal(err)
	}
	defer func() { _ = cf.Close() }()

	if err := set.ApplyCurrent(cf, filepath.Join(dir, "current.jsonl")); err != nil {
		t.Fatal(err)
	}

	return set
}

// The corpus is what the agent wrote: the state the helper observed at the
// hook is in current.jsonl, never in export.json.
func TestOracleExportsAreUnannotated(t *testing.T) {
	files, err := filepath.Glob("testdata/oracle*/v*/*/export.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no exports: %v", err)
	}

	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}

		if bytes.Contains(b, []byte("tvm_current")) {
			t.Errorf("%s has the retired tvm_current annotation; it belongs in current.jsonl", f)
		}
	}
}

// TestOracleUprobeRegisters checks what the actions that write registers did to
// a function that returns 1 for the argument 0 when nothing interferes.
func TestOracleUprobeRegisters(t *testing.T) {
	for dir, want := range map[string]string{
		"oracle/v1.8.0/uprobe-override-default":  `sum 7"`,  // argError
		"oracle/v1.8.0/uprobe-override-regs":     `sum 11"`, // rax=11
		"oracle/v1.7.1/uprobe-override-regs":     `sum 11"`,
		"oracle/v1.8.0/uprobe-override-all-regs": `sum 11"`,
		"oracle/v1.8.0/uprobe-set":               `"ret": 41,`, // the argument is 20
		"oracle/v1.7.1/uprobe-set":               `"ret": 1,`,  // nothing changed

		"oracle-arm64/v1.8.0/uprobe-override-default": `sum 7"`,  // argError
		"oracle-arm64/v1.8.0/uprobe-override-regs":    `sum 11"`, // x0=11
		"oracle-arm64/v1.8.0/uprobe-set":              `sum 41"`, // the argument is 20
		"oracle-arm64/v1.7.1/uprobe-set":              `sum 1"`,  // nothing changed
	} {
		dir = filepath.Join("testdata", dir)

		b, err := os.ReadFile(filepath.Join(dir, "outcomes.json"))
		if err != nil {
			t.Fatal(err)
		}

		if !strings.Contains(string(b), want) {
			t.Errorf("%s: the outcome has no %q", dir, want)
		}

		ps, err := ParseFile(filepath.Join(dir, "policy.yaml"), ParseOptions{Release: Release(filepath.Base(filepath.Dir(dir)))})
		if err != nil {
			t.Fatal(err)
		}

		warned := slices.ContainsFunc(ps[0].Diagnostics, func(d Diagnostic) bool {
			return strings.Contains(d.Message, "does not change the argument")
		})
		if warned != strings.HasSuffix(dir, "v1.7.1/uprobe-set") {
			t.Errorf("%s: warned about a Set that does nothing: %v", dir, warned)
		}
	}
}
