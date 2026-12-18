package vmrun

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompareVersions(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"5.1", "5.1", 0},
		{"5.1", "5.1.0", 0},
		{"5.10", "5.9", 1},
		{"4.19.322", "5.0", -1},
		{"6.1.194-debug", "6.1.194", 0},
		{"v6.1", "6.1.0", 0},
		{"6.12", "6.6", 1},
		{"", "0", 0},
	}
	for _, tt := range tests {
		if got := CompareVersions(tt.a, tt.b); got != tt.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
		if got := CompareVersions(tt.b, tt.a); got != -tt.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", tt.b, tt.a, got, -tt.want)
		}
	}
}

func run(series, release string, recs ...Record) KernelRun {
	return KernelRun{Series: series, Summary: &RunSummary{Series: series, Release: release, Started: true, Exited: true}, Records: recs}
}

func TestAggregateConsistent(t *testing.T) {
	m := Aggregate([]KernelRun{
		run("5.4", "5.4.296",
			Record{Check: "jmp32", Since: "5.1", Result: Present},
			Record{Check: "atomics", Since: "5.12", Result: Absent},
			Record{Check: "needs-root", Since: "4.0", Result: Skipped},
			Record{Check: "unpredicted", Result: Absent}),
		run("4.19", "4.19.322",
			Record{Check: "jmp32", Since: "5.1", Result: Absent},
			Record{Check: "atomics", Since: "5.12", Result: Absent}),
		run("5.15", "5.15.221",
			Record{Check: "jmp32", Since: "5.1", Result: Present},
			Record{Check: "atomics", Since: "5.12", Result: Present},
			Record{Check: "needs-root", Since: "4.0", Result: Present}),
	})
	if m.Disagreements() != 0 {
		t.Fatalf("disagreements: %v", m.Rows)
	}
	var order []string
	for _, k := range m.Kernels {
		order = append(order, k.Series)
	}
	if strings.Join(order, " ") != "4.19 5.4 5.15" {
		t.Errorf("kernel order = %v", order)
	}
	var buf bytes.Buffer
	if err := m.Write(&buf, true); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"jmp32", "5.1", "no", "skip", "unpredicted"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("table lacks %q:\n%s", want, buf.String())
		}
	}
	if strings.Contains(buf.String(), "DISAGREEMENT") {
		t.Errorf("table reports a disagreement:\n%s", buf.String())
	}
}

func TestAggregateDisagreements(t *testing.T) {
	m := Aggregate([]KernelRun{
		run("4.19", "4.19.322",
			Record{Check: "early", Since: "5.1", Result: Present},                 // loads below since
			Record{Check: "late", Since: "4.0", Result: Absent, Detail: "EACCES"}, // rejected above since
			Record{Check: "split", Since: "4.0", Result: Present}),                // since differs per kernel
		run("6.1", "6.1.194",
			Record{Check: "early", Since: "5.1", Result: Present},
			Record{Check: "late", Since: "4.0", Result: Present},
			Record{Check: "split", Since: "4.1", Result: Present}),
	})
	if got := m.Disagreements(); got != 3 {
		t.Fatalf("disagreements = %d, want 3: %+v", got, m.Rows)
	}
	var buf bytes.Buffer
	_ = m.Write(&buf, true)
	out := buf.String()
	for _, want := range []string{
		"DISAGREEMENT early: since 5.1 but loads on 4.19",
		"DISAGREEMENT late: since 4.0 but rejected on 4.19 (EACCES)",
		"reports since 4.1",
		"yes !",
		"no !",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestAggregateUsesReleaseNotSeries(t *testing.T) {
	// since 5.4.10: the 5.4 series image is 5.4.296, which is above it.
	m := Aggregate([]KernelRun{run("5.4", "5.4.296", Record{Check: "x", Since: "5.4.10", Result: Present})})
	if m.Disagreements() != 0 {
		t.Errorf("series compared instead of release: %+v", m.Rows)
	}
}

func TestFailedRuns(t *testing.T) {
	bad := run("5.4", "5.4.296")
	bad.Summary.ExitCode = 1
	m := Aggregate([]KernelRun{run("6.1", "6.1.194"), bad})
	if f := m.FailedRuns(); len(f) != 1 || f[0].Series != "5.4" {
		t.Errorf("FailedRuns = %+v", f)
	}
	var buf bytes.Buffer
	_ = m.Write(&buf, true)
	if !strings.Contains(buf.String(), "test binary failed on 5.4") {
		t.Errorf("output does not mention the failure:\n%s", buf.String())
	}
}

func TestRunSummaryWhy(t *testing.T) {
	tests := []struct {
		s    RunSummary
		fail bool
		why  string
	}{
		{RunSummary{Started: true, Exited: true}, false, ""},
		{RunSummary{Started: true, Exited: true, ExitCode: 1, ExitMessage: "exit status 1"}, true, "exit 1 (exit status 1)"},
		{RunSummary{Started: true, Exited: true, ExitCode: 2}, true, "exit 2"},
		{RunSummary{}, true, "guest never started"},
		{RunSummary{Started: true}, true, "guest stopped"},
		{RunSummary{TimedOut: true}, true, "timed out"},
		{RunSummary{Error: "boom", Exited: true}, true, "boom"},
	}
	for _, tt := range tests {
		if tt.s.Failed() != tt.fail || !strings.Contains(tt.s.Why(), tt.why) {
			t.Errorf("%+v: Failed %v Why %q; want %v %q", tt.s, tt.s.Failed(), tt.s.Why(), tt.fail, tt.why)
		}
	}
}

func TestCountTests(t *testing.T) {
	out := []byte("=== RUN   TestA\n--- PASS: TestA (0.00s)\r\n--- FAIL: TestB (0.1s)\n    --- PASS: TestB/sub (0s)\n--- SKIP: TestC (0s)\n--- PASS: TestD (0s)\n")
	p, f, s := CountTests(out)
	if p != 2 || f != 1 || s != 1 {
		t.Errorf("CountTests = %d %d %d, want 2 1 1", p, f, s)
	}
}

func TestLoadDir(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("6.1.jsonl", `{"suite":"s","feature":"a","since":"5.1","loaded":true}`+"\n")
	write("6.1.json", `{"series":"6.1","release":"6.1.194","started":true,"exited":true}`)
	write("4.19.json", `{"series":"4.19","started":true}`) // died before writing results
	write("README.txt", "ignored")
	runs, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	m := Aggregate(runs)
	if len(m.Kernels) != 2 || m.Kernels[0].Series != "4.19" || m.Kernels[1].Release() != "6.1.194" {
		t.Errorf("kernels = %+v", m.Kernels)
	}
	if len(m.FailedRuns()) != 1 {
		t.Errorf("failed runs = %+v", m.FailedRuns())
	}

	write("5.4.jsonl", "garbage\n")
	if _, err := LoadDir(dir); err == nil || !strings.Contains(err.Error(), "5.4.jsonl") {
		t.Errorf("LoadDir with a bad file: %v", err)
	}
}

func TestParseLoadcheckRecords(t *testing.T) {
	in := `{"suite":"isa","feature":"jmp32","since":"5.1","kernel":"6.1","release":"6.1.194","loaded":true,"verdict":"present","expected":"present","agree":true}
{"suite":"helper","feature":"helper:ktime","kernel":"6.1","loaded":false,"verdict":"absent","detail":"EINVAL"}
{"suite":"seccomp-flag","feature":"tsync","kernel":"6.1","loaded":false,"verdict":"inconclusive"}
`
	got, err := ParseRecords(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	want := []Record{
		{"isa:jmp32", "5.1", "6.1.194", Present, ""},
		{"helper:ktime", "", "6.1", Absent, "EINVAL"},
		{"seccomp-flag:tsync", "", "6.1", Skipped, ""},
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("record %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestMergeAndUniformRows(t *testing.T) {
	m := Aggregate([]KernelRun{
		run("4.19", "4.19.322",
			Record{Check: "dup", Result: Present}, Record{Check: "dup", Result: Absent, Detail: "bad"},
			Record{Check: "uniform", Result: Present},
			Record{Check: "differs", Result: Absent}),
		run("6.1", "6.1.194",
			Record{Check: "uniform", Result: Present},
			Record{Check: "differs", Result: Present},
			Record{Check: "dup", Result: Present}),
	})
	for _, r := range m.Rows {
		if r.Check == "dup" && (r.Cells[0].Verdict != Absent || r.Cells[0].Detail != "bad") {
			t.Errorf("duplicate records not merged to the absence: %+v", r.Cells[0])
		}
	}
	var short, long bytes.Buffer
	_ = m.Write(&short, false)
	_ = m.Write(&long, true)
	if strings.Contains(short.String(), "uniform") || !strings.Contains(short.String(), "differs") ||
		!strings.Contains(short.String(), "1 check(s) without a prediction") {
		t.Errorf("short table:\n%s", short.String())
	}
	if !strings.Contains(long.String(), "uniform") {
		t.Errorf("-all table lacks the uniform row:\n%s", long.String())
	}
}

func TestParseRecordsErrors(t *testing.T) {
	for name, in := range map[string]string{
		"not json":   "nope\n",
		"no feature": `{"suite":"s","verdict":"present"}` + "\n",
	} {
		if _, err := ParseRecords(strings.NewReader(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	got, err := ParseRecords(strings.NewReader(`{"suite":"s","feature":"s:x","loaded":true}` + "\n" + `{"suite":"s","feature":"y","loaded":false}` + "\n"))
	if err != nil || got[0].Check != "s:x" || got[0].Result != Present || got[1].Check != "s:y" || got[1].Result != Absent {
		t.Errorf("legacy loaded flag: %+v, %v", got, err)
	}
}

func TestBoundariesAndEmptyRuns(t *testing.T) {
	m := Aggregate([]KernelRun{
		run("4.19", "4.19.322", Record{Check: "isa:jmp32", Since: "5.1", Result: Absent}, Record{Check: "isa:old", Since: "3.0", Result: Present}),
		run("5.4", "5.4.296", Record{Check: "isa:jmp32", Since: "5.1", Result: Present}, Record{Check: "isa:old", Since: "3.0", Result: Present}),
		run("6.1", "6.1.194", Record{Check: "x", Result: Skipped}),
	})
	for _, r := range m.Rows {
		if r.Check == "isa:jmp32" && (!r.Bracketed() || r.Below != "4.19" || r.Above != "5.4") {
			t.Errorf("jmp32 boundary = %+v", r)
		}
		if r.Check == "isa:old" && r.Bracketed() {
			t.Error("a feature seen only as present is not bracketed")
		}
	}
	if e := m.EmptyRuns(); len(e) != 1 || e[0].Series != "6.1" {
		t.Errorf("EmptyRuns = %+v", e)
	}
	var buf bytes.Buffer
	_ = m.Write(&buf, false)
	for _, want := range []string{"BOUNDARIES: 2 feature(s)", "transition observed for 1", "(4.19, 5.4]: consistent", "NO RESULTS on 6.1"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, buf.String())
		}
	}
}
