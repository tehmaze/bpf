package agreement_test

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tehmaze/bpf/ebpf/verifier"
)

var updateAgreement = flag.Bool("update-agreement", false,
	"rewrite testdata/oracle/matrix.md and known_gaps.tsv (needs BPF_SELFTESTS_DIR)")

// maxReported bounds the cells that a failure names.
const maxReported = 50

// verifierDir is package ebpf/verifier in the root module, which holds the
// recorded oracle tables.
const verifierDir = "../../../ebpf/verifier"

// TestAgreement compares the verifier with the verdicts that 13 kernels gave
// on the selftest corpus and the clang fixtures (testdata/oracle). It fails
// when a cell gets worse than known_gaps.tsv records. The selftest corpus is
// GPL and never committed: it takes part when BPF_SELFTESTS_DIR names a
// directory of its *.bpf.o objects (make corpus builds build/selftests).
// With -update-agreement it rewrites matrix.md and known_gaps.tsv instead.
func TestAgreement(t *testing.T) {
	oracle := filepath.Join(verifierDir, "testdata", "oracle")
	ks, rows, err := readVerdicts(filepath.Join(oracle, "verdicts.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	byCase := map[[2]string][]verdict{}
	for _, r := range rows {
		byCase[[2]string{r.Suite, r.Case}] = r.Cells
	}

	progs, err := clangPrograms(filepath.Join(verifierDir, "..", "testdata", "clang"))
	if err != nil {
		t.Fatal(err)
	}
	if len(progs) == 0 {
		t.Fatal("no clang fixtures")
	}
	dir := os.Getenv("BPF_SELFTESTS_DIR")
	if dir != "" && testing.Short() && !*updateAgreement {
		t.Log("short mode: skipping the selftest corpus")
		dir = ""
	}
	if dir != "" {
		st, err := selftestPrograms(dir, ks.Versions...)
		if err != nil {
			t.Fatal(err)
		}
		progs = append(progs, st...)
	} else if *updateAgreement {
		t.Fatal("-update-agreement needs BPF_SELFTESTS_DIR: the matrix covers both suites")
	} else {
		t.Log("BPF_SELFTESTS_DIR is not set: judging the clang suite only, ignoring the selftests rows of known_gaps.tsv")
	}
	// Keep the programs that verdicts.tsv knows and that some kernel gave a
	// verdict on: the others have no cell to judge.
	known := progs[:0]
	unknown, inconclusive := 0, 0
	for _, p := range progs {
		cells, ok := byCase[[2]string{p.Suite, p.Case}]
		switch {
		case !ok:
			unknown++
		case !slices.ContainsFunc(cells, func(v verdict) bool { return v.Accepted || v.Rejected }):
			inconclusive++
		default:
			known = append(known, p)
		}
	}
	if unknown > 0 {
		t.Logf("%d programs are not in verdicts.tsv and are skipped", unknown)
	}
	if inconclusive > 0 {
		t.Logf("%d programs have no verdict from any kernel and are skipped", inconclusive)
	}

	start := time.Now()
	cells := runAll(ks, byCase, known)
	t.Logf("judged %d cells of %d programs in %s", len(cells), len(known), time.Since(start).Round(time.Millisecond))
	logSummary(t, ks, cells)

	matrix := filepath.Join(oracle, "matrix.md")
	gapsPath := filepath.Join(oracle, "known_gaps.tsv")
	if *updateAgreement {
		if err := os.WriteFile(matrix, []byte(renderMatrix(ks, cells)), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(gapsPath, []byte(renderGaps(ks, cells)), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}

	logGaps(t, cells)
	gaps, err := readGaps(gapsPath)
	if err != nil {
		t.Fatal(err)
	}
	bad, improved := regressions(cells, gaps)
	if improved > 0 {
		t.Logf("%d recorded gaps now agree: run with -update-agreement to record the progress", improved)
	}
	if len(bad) > 0 {
		shown := bad
		if len(shown) > maxReported {
			shown = shown[:maxReported]
		}
		t.Errorf("%d cells are worse than known_gaps.tsv records (first %d):\n%s",
			len(bad), len(shown), strings.Join(shown, "\n"))
	}
}

// logGaps logs our message for the first cells that are not agreement. The
// messages are not recorded in known_gaps.tsv.
func logGaps(t *testing.T, cells []cell) {
	t.Helper()
	n := 0
	for _, c := range cells {
		if c.Cat.isAgree() {
			continue
		}
		if n++; n > maxReported {
			t.Logf("... and more cells that are not agreement")
			return
		}
		t.Logf("%s %s on %s: %s: %s", c.Suite, c.Case, c.Kernel, c.Cat, clipMsg(c.Msg))
	}
}

// logSummary logs one line per suite and kernel.
func logSummary(t *testing.T, ks kernels, cells []cell) {
	t.Helper()
	tl := tally(cells)
	for _, suite := range []string{suiteClang, suiteSelftests} {
		for _, rel := range ks.Releases {
			c := tl[suite][rel]
			if c == nil {
				continue
			}
			t.Logf("%s %s: judged %d, agree %d (kind %d), unsound %d, over-strict %d, not-judged %d, panic %d, timeout %d, %s",
				suite, rel, c.Judged, c.By[catAgree], c.By[catAgreeKind], c.By[catUnsound],
				c.By[catOverStrict], c.By[catNotJudged], c.By[catPanic], c.By[catTimeout], c.percent())
		}
	}
}

func TestKernelKind(t *testing.T) {
	tests := []struct {
		slug string
		want verifier.Kind
	}{
		{"invalid-mem-access", verifier.KindMemAccess},
		{"invalid-access-to-packet", verifier.KindMemAccess},
		{"invalid-bpf_context-access-off-size", verifier.KindContext},
		{"invalid-access-to-flow-keys-off", verifier.KindContext},
		{"read_ok", verifier.KindUninit},
		{"invalid-read-from-stack-off-size", verifier.KindUninit},
		{"invalid-variable-offset-read-from-stack", verifier.KindMemAccess},
		{"pointer-pointer-prohibited", verifier.KindPointerArith},
		{"math-between-fp-pointer-and-register", verifier.KindPointerArith},
		{"invalid-func-unknown", verifier.KindHelper},
		{"type-ctx-expected-fp-pkt-pkt_meta", verifier.KindHelper},
		{"back-edge-from-insn-to", verifier.KindLoop},
		{"infinite-loop-detected-at-insn", verifier.KindLoop},
		{"bpf-program-is-too-large-processed", verifier.KindComplexity},
		{"unreachable-insn", verifier.KindStructure},
		{"jump-out-of-range-from-insn", verifier.KindStructure},
		{"last-insn-is-not-an-exit", verifier.KindStructure},
		{"at-program-exit-the-register-has", verifier.KindReturn},
		{"combined-stack-size-of-calls-is", verifier.KindLimit},
		{"bpf_atomic-uses-invalid-atomic-opcode", verifier.KindStructure},
		{"bpf_atomic-stores-into-pkt-is-not", verifier.KindMemAccess},
		{"bpf_atomic-stores-into-ctx-is-not", verifier.KindContext},
		{"is-invalid", verifier.KindOther},
	}
	for _, tt := range tests {
		if got := kernelKind(tt.slug); got != tt.want {
			t.Errorf("kernelKind(%q) = %v, want %v", tt.slug, got, tt.want)
		}
	}
}

func TestReadVerdicts(t *testing.T) {
	ks, rows, err := readVerdicts(filepath.Join(verifierDir, "testdata", "oracle", "verdicts.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	if len(ks.Releases) != 13 || ks.Versions[0].String() != "4.19" || ks.Versions[12].String() != "7.3" {
		t.Errorf("kernels = %v %v", ks.Releases, ks.Versions)
	}
	if len(rows) == 0 {
		t.Fatal("no rows")
	}
	for _, r := range rows {
		if len(r.Cells) != len(ks.Releases) {
			t.Fatalf("%s %s: %d cells", r.Suite, r.Case, len(r.Cells))
		}
	}
}

func TestClassify(t *testing.T) {
	rej := verdict{Rejected: true, Kind: "invalid-mem-access"}
	acc := verdict{Accepted: true}
	tests := []struct {
		name string
		k    verdict
		o    outcome
		want category
	}{
		{"accept", acc, outcome{Res: &verifier.Result{}}, catAgree},
		{"unsound", rej, outcome{Res: &verifier.Result{}}, catUnsound},
		{"over-strict", acc, outcome{Err: &verifier.Error{Kind: verifier.KindMemAccess}}, catOverStrict},
		{"reject-kind", rej, outcome{Err: &verifier.Error{Kind: verifier.KindMemAccess}}, catAgreeKind},
		{"reject-other-kind", rej, outcome{Err: &verifier.Error{Kind: verifier.KindLoop}}, catAgree},
		{"not-judged", rej, outcome{Err: fmt.Errorf("walk: %w", verifier.ErrNotImplemented)}, catNotJudged},
		{"panic", acc, outcome{Panicked: true}, catPanic},
		{"timeout", acc, outcome{TimedOut: true}, catTimeout},
	}
	for _, tt := range tests {
		if got, _ := classify(tt.k, tt.o); got != tt.want {
			t.Errorf("%s: %s, want %s", tt.name, got, tt.want)
		}
	}
}

func TestRegressions(t *testing.T) {
	gaps := map[gapKey]category{
		{"s", "a", "k"}: catNotJudged,
		{"s", "b", "k"}: catOverStrict,
		{"s", "c", "k"}: catUnsound,
		{"s", "d", "k"}: catNotJudged,
	}
	cells := []cell{
		{"s", "a", "k", catUnsound, ""},    // worse
		{"s", "b", "k", catUnsound, ""},    // worse
		{"s", "c", "k", catNotJudged, ""},  // fine
		{"s", "d", "k", catAgree, ""},      // improved
		{"s", "e", "k", catOverStrict, ""}, // unlisted
		{"s", "f", "k", catPanic, ""},      // unlisted panic
		{"s", "g", "k", catAgreeKind, ""},
		{"s", "h", "k", catTimeout, ""}, // unlisted timeout: never a regression
	}
	bad, improved := regressions(cells, gaps)
	if len(bad) != 4 || improved != 1 {
		t.Errorf("bad = %d (%v), improved = %d; want 4 and 1", len(bad), bad, improved)
	}
}

func TestGapsRoundTrip(t *testing.T) {
	ks := kernels{Releases: []string{"1.1.1", "2.2.2", "3.3.3"}}
	cells := []cell{
		{"s", "a", "1.1.1", catAgreeKind, ""},
		{"s", "a", "3.3.3", catUnsound, "accepted"},
		{"s", "b", "1.1.1", catAgree, ""},
		{"s", "c", "2.2.2", catNotJudged, "x"},
		{"s", "c", "3.3.3", catOverStrict, "y"},
	}
	text := renderGaps(ks, cells)
	want := "#suite\tcase\t1.1.1\t2.2.2\t3.3.3\ns\ta\t.\t-\tU\ns\tc\t-\tn\tx\n"
	if text != want {
		t.Fatalf("renderGaps = %q, want %q", text, want)
	}
	path := filepath.Join(t.TempDir(), "gaps.tsv")
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := readGaps(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[gapKey{"s", "a", "3.3.3"}] != catUnsound ||
		got[gapKey{"s", "c", "2.2.2"}] != catNotJudged || got[gapKey{"s", "c", "3.3.3"}] != catOverStrict {
		t.Errorf("readGaps = %v", got)
	}
}
