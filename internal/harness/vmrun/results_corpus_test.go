package vmrun

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/internal/harness/loadcheck"
)

func bp(b bool) *bool { return &b }

func ip(v int32) *int32 { return &v }

// corpusRec builds a selftest record with the annotation expectation and the
// kernel verdict.
func corpusRec(name, verdict, expected string, st loadcheck.Selftest) loadcheck.Record {
	r := loadcheck.Record{
		Suite: loadcheck.SuiteSelftests, Feature: name, Kernel: "6.18", Release: "6.18.2",
		Loaded: verdict == loadcheck.VerdictPresent, Verdict: verdict, Expected: expected, Selftest: &st,
	}
	r.Compare()
	return r
}

func sampleCorpus() []loadcheck.Record {
	return []loadcheck.Record{
		// Agrees with the annotation, log and our verifier match.
		corpusRec("a.o:ok", loadcheck.VerdictPresent, loadcheck.VerdictPresent,
			loadcheck.Selftest{Msgs: 1, MsgMatch: bp(true), Ours: "accept", OursAgree: bp(true),
				Want: ip(1), Got: ip(1), RetvalAgree: bp(true), VMGot: ip(1), VMAgree: bp(true)}),
		// The kernel rejects, as annotated; the message differs; we accept.
		corpusRec("a.o:rej", loadcheck.VerdictAbsent, loadcheck.VerdictAbsent,
			loadcheck.Selftest{Msgs: 1, MsgMatch: bp(false), Ours: "accept", OursAgree: bp(false)}),
		// An exception: loaded where __failure was annotated.
		corpusRec("b.o:odd", loadcheck.VerdictPresent, loadcheck.VerdictAbsent,
			loadcheck.Selftest{Ours: "reject", OursAgree: bp(false)}),
		// A wrong return value, and a run that failed.
		corpusRec("b.o:rv", loadcheck.VerdictPresent, loadcheck.VerdictPresent,
			loadcheck.Selftest{Want: ip(2), Got: ip(3), RetvalAgree: bp(false), VMGot: ip(2), VMAgree: bp(false)}),
		corpusRec("b.o:norun", loadcheck.VerdictPresent, loadcheck.VerdictPresent,
			loadcheck.Selftest{Want: ip(0), RunErr: "BPF_PROG_TEST_RUN: operation not supported", BTF: loadcheck.BTFDropped}),
		// Not run.
		{Suite: loadcheck.SuiteSelftests, Feature: "c.o:new", Verdict: loadcheck.VerdictInconclusive,
			Expected: loadcheck.VerdictPresent, Reason: loadcheck.ReasonProgType, Selftest: &loadcheck.Selftest{}},
		{Suite: loadcheck.SuiteSelftests, Feature: "c.o:new2", Verdict: loadcheck.VerdictInconclusive,
			Reason: loadcheck.ReasonProgType, Selftest: &loadcheck.Selftest{}},
		// Skipped by the loader.
		{Suite: loadcheck.SuiteSelftests, Feature: "d.o:f", Verdict: loadcheck.VerdictInconclusive,
			Reason: "skip:load:core", Selftest: &loadcheck.Selftest{}},
		{Suite: loadcheck.SuiteSelftests, Feature: "d.o", Verdict: loadcheck.VerdictInconclusive,
			Reason: "skip:object", Selftest: &loadcheck.Selftest{}},
	}
}

func TestCorpusOf(t *testing.T) {
	s := CorpusOf(sampleCorpus())
	if s.Cases != 7 || s.Loaded != 4 || s.Rejected != 1 || s.NotRunTotal() != 2 {
		t.Errorf("cases %d, loaded %d, rejected %d, not run %d", s.Cases, s.Loaded, s.Rejected, s.NotRunTotal())
	}
	if s.NotRun[loadcheck.ReasonProgType] != 2 {
		t.Errorf("not run: %v", s.NotRun)
	}
	if s.Skipped["load:core"] != 1 || s.Skipped["object"] != 1 {
		t.Errorf("skipped: %v", s.Skipped)
	}
	check := func(name string, got, want Ratio) {
		t.Helper()
		if got != want {
			t.Errorf("%s = %v, want %v", name, got, want)
		}
	}
	check("annotation", s.Annot, Ratio{4, 5})
	check("msg", s.Msg, Ratio{1, 2})
	check("ours", s.Ours, Ratio{1, 3})
	check("retval", s.Retval, Ratio{1, 2})
	check("vm", s.VM, Ratio{1, 2})
	if s.BTFDropped != 1 {
		t.Errorf("BTF dropped = %d, want 1", s.BTFDropped)
	}
	if s.RunErrors != 1 {
		t.Errorf("run errors = %d", s.RunErrors)
	}
	if len(s.Exceptions) != 2 || s.Exceptions[0].Name != "b.o:odd" || s.Exceptions[0].Kind != "verdict" ||
		s.Exceptions[1].Name != "b.o:rv" || s.Exceptions[1].Detail != "kernel returned 3, annotation 2" {
		t.Errorf("exceptions: %+v", s.Exceptions)
	}
}

func TestRatioString(t *testing.T) {
	for r, want := range map[Ratio]string{{}: "-", {1, 4}: "1/4 25.0%", {3, 3}: "3/3 100.0%"} {
		if got := r.String(); got != want {
			t.Errorf("%+v = %q, want %q", r, got, want)
		}
	}
}

// The corpus is not a check of the matrix: it must not add rows or count as
// the results of a check.
func TestParseRecordsLeavesCorpus(t *testing.T) {
	in := `{"suite":"isa","feature":"jmp32","since":"5.1","loaded":true,"verdict":"present"}
{"suite":"selftests","feature":"a.o:f","loaded":true,"verdict":"present","expected":"present"}
`
	recs, err := ParseRecords(strings.NewReader(in))
	if err != nil || len(recs) != 1 || recs[0].Check != "isa:jmp32" {
		t.Fatalf("ParseRecords = %+v, %v", recs, err)
	}
	corpus, err := ParseCorpus(strings.NewReader(in))
	if err != nil || len(corpus) != 1 || corpus[0].Feature != "a.o:f" {
		t.Fatalf("ParseCorpus = %+v, %v", corpus, err)
	}
}

func writeCorpusRun(t *testing.T, dir, series string, recs []loadcheck.Record) {
	t.Helper()
	var buf bytes.Buffer
	for _, r := range recs {
		if err := loadcheck.WriteRecord(&buf, r); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, series+".jsonl"), buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

func corpusMatrix(t *testing.T) Matrix {
	t.Helper()
	dir := t.TempDir()
	writeCorpusRun(t, dir, "5.10", sampleCorpus()[:3])
	writeCorpusRun(t, dir, "6.18", sampleCorpus())
	runs, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return Aggregate(runs)
}

func TestMatrixWriteCorpus(t *testing.T) {
	m := corpusMatrix(t)
	if len(m.Rows) != 0 {
		t.Errorf("the corpus made %d rows in the check matrix", len(m.Rows))
	}
	if n := len(m.EmptyRuns()); n != 0 {
		t.Errorf("%d empty runs although the corpus has conclusive records", n)
	}
	var out bytes.Buffer
	if err := m.Write(&out, false); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	for _, want := range []string{
		"SELFTEST CORPUS", "ANNOTATION", "5.10", "6.18", "all",
		"not run on 6.18: prog-type-unsupported 2",
		"6.18: 1 program(s) were judged without BTF",
		"skipped by the corpus loader (6.18): load:core 1, object 1",
		"exceptions on 6.18: 2 disagreement(s)",
		"b.o:odd [verdict] kernel present, annotation absent",
		"b.o:rv [retval] kernel returned 3, annotation 2",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
	if strings.Contains(s, "no check results found") {
		t.Errorf("a corpus-only run is reported as having no results:\n%s", s)
	}
}

func TestMatrixWriteMarkdown(t *testing.T) {
	m := corpusMatrix(t)
	var out bytes.Buffer
	if err := m.WriteMarkdown(&out, false); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	for _, want := range []string{
		"## loadcheck", "### Selftest corpus",
		"| KERNEL | CASES | LOADED |", "| --- | --- |", "| 6.18 | 7 | 4 | 1 | 2 | 4/5 80.0% |",
		"- `b.o:odd` [verdict]",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
}

// With checks and no corpus the markdown has the check table only.
func TestMatrixWriteMarkdownChecks(t *testing.T) {
	m := Aggregate([]KernelRun{
		run("4.19", "4.19.322", Record{Check: "jmp32", Since: "5.1", Result: Present}),
		run("6.1", "6.1.1", Record{Check: "jmp32", Since: "5.1", Result: Present}),
	})
	var out bytes.Buffer
	if err := m.WriteMarkdown(&out, false); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	if !strings.Contains(s, "| `jmp32` | 5.1 | yes **!** | yes |") || !strings.Contains(s, "**disagreement**") {
		t.Errorf("markdown:\n%s", s)
	}
	if strings.Contains(s, "Selftest corpus") {
		t.Errorf("a corpus section without a corpus:\n%s", s)
	}
}

func TestCorpusExceptionsLimit(t *testing.T) {
	var recs []loadcheck.Record
	for i := range maxExceptions + 5 {
		recs = append(recs, corpusRec("x.o:f"+strings.Repeat("a", i%3), loadcheck.VerdictPresent, loadcheck.VerdictAbsent, loadcheck.Selftest{}))
	}
	dir := t.TempDir()
	writeCorpusRun(t, dir, "6.18", recs)
	runs, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	_ = Aggregate(runs).Write(&out, false)
	if !strings.Contains(out.String(), "... and 5 more") {
		t.Errorf("no truncation note:\n%s", out.String())
	}
}
