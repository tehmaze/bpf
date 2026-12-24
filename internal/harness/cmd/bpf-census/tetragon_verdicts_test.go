package main

import (
	"cmp"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/internal/tetragonobj"
)

// The census against the kernel, for Tetragon. Unlike the Cilium comparison,
// which gets a kernel verdict for every program, our loader cannot build the
// Tetragon programs that call extern kfuncs or read ksyms, so those have no
// kernel verdict and are recorded as "blocked": uncovered, not a refusal. The
// soundness check fires only when the kernel refuses a program the census
// verified, never on a blocked one.
const (
	tetragonVerdictsFile  = "testdata/tetragon-verdicts.tsv"
	tetragonAgreementFile = "testdata/tetragon-agreement.md"
	tetragonVerdictsHead  = "kernel\tobject\tprogram\tkernel_result\tours\treason"
)

// A tgVerdict pairs the census verdict for one Tetragon program on one kernel
// with what that kernel did when the program was loaded.
type tgVerdict struct {
	kernel, object, program string

	// kernelResult is "loaded", "refused" (the kernel's verifier turned it
	// down) or "blocked" (our loader could not build it: an extern kfunc or
	// ksym, or a map this guest will not create).
	kernelResult string

	// ours is the census result, and reason the census message with the
	// per-program details taken out.
	ours, reason string
}

func (v tgVerdict) confirmed() bool     { return v.kernelResult == "loaded" }
func (v tgVerdict) kernelRefuses() bool { return v.kernelResult == "refused" }
func (v tgVerdict) weVerify() bool      { return v.ours == resVerified }

// kernelResult maps a kstats result column to loaded, refused or blocked.
func kernelResult(result string) string {
	switch result {
	case "loaded", "refused":
		return result
	default: // blocked-ours, not-built, object-error
		return "blocked"
	}
}

func readTetragonVerdicts(t *testing.T) (header []string, vs []tgVerdict) {
	t.Helper()
	b, err := os.ReadFile(tetragonVerdictsFile)
	if err != nil {
		t.Fatal(err)
	}
	columns := false
	for i, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		switch {
		case strings.HasPrefix(line, "#"):
			header = append(header, line)
			continue
		case !columns:
			if line != tetragonVerdictsHead {
				t.Fatalf("%s:%d: columns %q, want %q", tetragonVerdictsFile, i+1, line, tetragonVerdictsHead)
			}
			columns = true
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 6 {
			t.Fatalf("%s:%d: %d fields, want 6", tetragonVerdictsFile, i+1, len(f))
		}
		vs = append(vs, tgVerdict{f[0], f[1], f[2], f[3], f[4], f[5]})
	}
	return header, vs
}

func writeTetragonVerdicts(t *testing.T, header []string, vs []tgVerdict) {
	t.Helper()
	slices.SortFunc(vs, func(a, b tgVerdict) int {
		return cmp.Or(compareSeries(a.kernel, b.kernel), cmp.Compare(a.object, b.object), cmp.Compare(a.program, b.program))
	})
	var b strings.Builder
	for _, h := range header {
		b.WriteString(h)
		b.WriteByte('\n')
	}
	b.WriteString(tetragonVerdictsHead)
	b.WriteByte('\n')
	for _, v := range vs {
		fmt.Fprintf(&b, "%s\t%s\t%s\t%s\t%s\t%s\n", v.kernel, v.object, v.program, v.kernelResult, v.ours, v.reason)
	}
	if err := os.MkdirAll("testdata", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tetragonVerdictsFile, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

// tetragonAgreement is tetragon-agreement.md for vs: per kernel, how many
// programs the census verifies, how many of those the kernel loads (confirmed),
// how many it refuses (an unsound cell), how many it loads that the census does
// not verify, and how many have no kernel verdict because our loader could not
// build them.
func tetragonAgreement(vs []tgVerdict) string {
	var kernels []string
	type counts struct{ verify, confirmed, unsound, kernelOnly, blocked, bothRefuse int }
	per := map[string]*counts{}
	for _, v := range vs {
		c := per[v.kernel]
		if c == nil {
			c = &counts{}
			per[v.kernel] = c
			kernels = append(kernels, v.kernel)
		}
		if v.weVerify() {
			c.verify++
		}
		switch {
		case v.weVerify() && v.confirmed():
			c.confirmed++
		case v.weVerify() && v.kernelRefuses():
			c.unsound++
		case v.confirmed():
			c.kernelOnly++
		case v.kernelRefuses():
			c.bothRefuse++
		default:
			c.blocked++
		}
	}
	slices.SortFunc(kernels, compareSeries)
	var b strings.Builder
	b.WriteString("# The Tetragon census against the kernel\n\n")
	b.WriteString("Every program of the pinned Tetragon objects, judged by the census on the kernels where the agent\n")
	b.WriteString("picks it and loaded on that kernel. TestTetragonKernelVerdictsFromTables writes this file with\n")
	b.WriteString("tetragon-verdicts.tsv. A program whose loader our side cannot build (an extern kfunc or ksym) has no\n")
	b.WriteString("kernel verdict and is counted as blocked, not as a disagreement.\n\n")
	b.WriteString("| kernel | the census verifies | the kernel loads (confirmed) | the kernel refuses (unsound) | the kernel loads, the census does not verify | both refuse | no kernel verdict (loader blocked) |\n")
	b.WriteString("|---|---|---|---|---|---|---|\n")
	for _, k := range kernels {
		c := per[k]
		fmt.Fprintf(&b, "| %s | %d | %d | %d | %d | %d | %d |\n", k, c.verify, c.confirmed, c.unsound, c.kernelOnly, c.bothRefuse, c.blocked)
	}
	return b.String()
}

// TestTetragonKernelVerdictsFromTables writes tetragon-verdicts.tsv and
// tetragon-agreement.md afresh from a full Tetragon census table, the kernel's
// verdicts of the same objects (TestTetragonKernelStats on each kernel) and the
// commit the census ran on. It runs only when all three are given.
func TestTetragonKernelVerdictsFromTables(t *testing.T) {
	census, kstats, commit := os.Getenv("BPF_CENSUS_TABLE"), os.Getenv("BPF_TETRAGON_KERNEL_STATS"), os.Getenv("BPF_CENSUS_COMMIT")
	if census == "" || kstats == "" || commit == "" {
		t.Skip("set BPF_CENSUS_TABLE, BPF_TETRAGON_KERNEL_STATS and BPF_CENSUS_COMMIT to write testdata/tetragon-verdicts.tsv afresh")
	}
	rows, err := readTable(census)
	if err != nil {
		t.Fatal(err)
	}
	ours := map[[3]string]row{}
	for _, r := range rows {
		if r.source == "tetragon" {
			ours[[3]string{r.kernel, r.object, r.program}] = r
		}
	}
	b, err := os.ReadFile(kstats)
	if err != nil {
		t.Fatal(err)
	}
	var vs []tgVerdict
	seen := map[[3]string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		// TETRAGON_STAT series object program type loader result insns ...
		f := strings.Split(line, "\t")
		if len(f) < 7 || f[0] != "TETRAGON_STAT" {
			continue
		}
		k := [3]string{f[1], f[2], f[3]}
		r, ok := ours[k]
		if !ok {
			t.Fatalf("%v: in the kernel's verdicts, not in the census table", k)
		}
		if seen[k] {
			continue
		}
		seen[k] = true
		why := ""
		if r.result != resVerified {
			why = reason(r.message, r.program)
		}
		vs = append(vs, tgVerdict{f[1], f[2], f[3], kernelResult(f[6]), r.result, why})
	}
	if len(vs) == 0 {
		t.Fatal("no Tetragon kernel verdicts")
	}
	series := map[string]bool{}
	for _, v := range vs {
		series[v.kernel] = true
	}
	var ks []string
	for s := range series {
		ks = append(ks, s)
	}
	slices.SortFunc(ks, compareSeries)
	kernels, err := kernelLines(ks...)
	if err != nil {
		t.Fatal(err)
	}
	header := append([]string{"# census: bpf-census -source tetragon at " + commit, tetragonObjectsLine()}, kernels...)
	writeTetragonVerdicts(t, header, vs)
	if err := os.WriteFile(tetragonAgreementFile, []byte(tetragonAgreement(vs)), 0o644); err != nil {
		t.Fatal(err)
	}
}

// tetragonObjectsLine names the pinned Tetragon objects in the verdicts header.
func tetragonObjectsLine() string {
	return fmt.Sprintf("# objects: Tetragon %s %s, pinned by %s", tetragonobj.Repo, tetragonobj.Tag, tetragonobj.Index)
}

// TestTetragonKernelAgreementFile checks that tetragon-agreement.md is what
// tetragon-verdicts.tsv says.
func TestTetragonKernelAgreementFile(t *testing.T) {
	_, vs := readTetragonVerdicts(t)
	want := tetragonAgreement(vs)
	got, err := os.ReadFile(tetragonAgreementFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("%s does not match %s: write both with TestTetragonKernelVerdictsFromTables", tetragonAgreementFile, tetragonVerdictsFile)
	}
}

// TestTetragonKernelSoundness fails when the census verifies a program the
// kernel refuses: a program recorded as verified must load on the kernel it is
// judged on, or the verifier is unsound. A blocked program (our loader could
// not build it) has no kernel verdict and is not a counterexample.
func TestTetragonKernelSoundness(t *testing.T) {
	_, vs := readTetragonVerdicts(t)
	if len(vs) == 0 {
		t.Skip("no Tetragon kernel verdicts recorded")
	}
	for _, v := range vs {
		if v.weVerify() && v.kernelRefuses() {
			t.Errorf("%s %s on %s: recorded as verified, but the kernel refuses it: %s", v.object, v.program, v.kernel, v.reason)
		}
	}
}
