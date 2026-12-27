package main

import (
	"cmp"
	"crypto/sha256"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

// The tools census against the kernel. A program that the loader of the harness
// cannot prepare has no kernel verdict and is recorded as "blocked": uncovered,
// not a refusal.
const (
	toolsVerdictsFile  = "testdata/tools-verdicts.tsv"
	toolsAgreementFile = "testdata/tools-agreement.md"
	toolsVerdictsHead  = "kernel\tobject\tprogram\tkernel_result\tinsns\tours\treason\tkernel_message"

	toolsObjectsList = "../../toolsobj/objects.sha256"
)

// A toolsVerdict pairs the census verdict for one program of a tool on one
// kernel with what that kernel did when the program was loaded.
type toolsVerdict struct {
	kernel, object, program string

	// kernelResult is "loaded", "refused" or "blocked".
	kernelResult string

	// insns is how many instructions the kernel processed, or empty.
	insns string

	// ours is the census result, and reason the census message with the
	// per-program details taken out.
	ours, reason string

	// message is the kernel's first error line for a refused program, and
	// why the loader could not prepare a blocked one.
	message string
}

func readToolsVerdicts(t *testing.T) (vs []toolsVerdict) {
	t.Helper()
	b, err := os.ReadFile(toolsVerdictsFile)
	if err != nil {
		t.Fatal(err)
	}
	columns := false
	for i, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		switch {
		case strings.HasPrefix(line, "#"):
			continue
		case !columns:
			if line != toolsVerdictsHead {
				t.Fatalf("%s:%d: columns %q, want %q", toolsVerdictsFile, i+1, line, toolsVerdictsHead)
			}
			columns = true
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 8 {
			t.Fatalf("%s:%d: %d fields, want 8", toolsVerdictsFile, i+1, len(f))
		}
		vs = append(vs, toolsVerdict{f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7]})
	}
	return vs
}

// toolsAgreement is tools-agreement.md for vs: per kernel, what the census says
// of each program against what the kernel does with it.
func toolsAgreement(vs []toolsVerdict) string {
	// The cells by census result (verified, refused, anything else) and
	// kernel result.
	ours := []string{resVerified, resRefused, resUnverified}
	theirs := []string{"loaded", "refused", "blocked"}
	per := map[string]*[3][3]int{}
	var kernels []string
	for _, v := range vs {
		c := per[v.kernel]
		if c == nil {
			c = &[3][3]int{}
			per[v.kernel] = c
			kernels = append(kernels, v.kernel)
		}
		i := slices.Index(ours, v.ours)
		if i < 0 {
			i = 2
		}
		c[i][max(0, slices.Index(theirs, v.kernelResult))]++
	}
	slices.SortFunc(kernels, compareSeries)

	var b strings.Builder
	b.WriteString("# The tools census against the kernel\n\n")
	b.WriteString("Every program of the objects that toolsobj/build.sh builds, judged by bpf-verify and loaded on the\n")
	b.WriteString("same kernel series. TestToolsKernelVerdictsFromTables writes this file with tools-verdicts.tsv. A\n")
	b.WriteString("program that the loader of the harness cannot prepare has no kernel verdict.\n\n")
	row := func(cells ...any) {
		for _, c := range cells {
			fmt.Fprintf(&b, "| %v ", c)
		}
		b.WriteString("|\n")
	}
	head := []any{"census and kernel"}
	for _, k := range kernels {
		head = append(head, k)
	}
	row(head...)
	b.WriteString(strings.Repeat("|---", len(head)) + "|\n")
	for _, c := range []struct {
		name      string
		ours, got int
	}{
		{"verified, the kernel loads", 0, 0},
		{"verified, the kernel refuses (unsound)", 0, 1},
		{"verified, no kernel verdict", 0, 2},
		{"refused, the kernel loads", 1, 0},
		{"refused, the kernel refuses", 1, 1},
		{"refused, no kernel verdict", 1, 2},
		{"unverified, the kernel loads", 2, 0},
		{"unverified, the kernel refuses", 2, 1},
		{"unverified, no kernel verdict", 2, 2},
	} {
		cells := []any{c.name}
		for _, k := range kernels {
			cells = append(cells, per[k][c.ours][c.got])
		}
		row(cells...)
	}
	total := []any{"programs"}
	for _, k := range kernels {
		n := 0
		for _, r := range per[k] {
			n += r[0] + r[1] + r[2]
		}
		total = append(total, n)
	}
	row(total...)
	return b.String()
}

// TestToolsKernelVerdictsFromTables writes tools-verdicts.tsv and
// tools-agreement.md afresh from a tools census table, the kernel's verdicts of
// the same objects (TestToolsKernelStats on each kernel) and the commit the
// census ran on. It runs only when all three are given.
func TestToolsKernelVerdictsFromTables(t *testing.T) {
	census, kstats, commit := os.Getenv("BPF_CENSUS_TABLE"), os.Getenv("BPF_TOOLS_KERNEL_STATS"), os.Getenv("BPF_CENSUS_COMMIT")
	if census == "" || kstats == "" || commit == "" {
		t.Skip("set BPF_CENSUS_TABLE, BPF_TOOLS_KERNEL_STATS and BPF_CENSUS_COMMIT to write testdata/tools-verdicts.tsv afresh")
	}
	rows, err := readTable(census)
	if err != nil {
		t.Fatal(err)
	}
	ours := map[[3]string]row{}
	for _, r := range rows {
		if project, ok := strings.CutPrefix(r.source, toolsSource); ok {
			ours[[3]string{r.kernel, project + "/" + r.object, r.program}] = r
		}
	}
	b, err := os.ReadFile(kstats)
	if err != nil {
		t.Fatal(err)
	}
	var vs []toolsVerdict
	seen := map[[3]string]bool{}
	series := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		// TOOLS_STAT series object program type result insns errno note
		f := strings.Split(line, "\t")
		if len(f) != 9 || f[0] != "TOOLS_STAT" {
			continue
		}
		k := [3]string{f[1], f[2], f[3]}
		if seen[k] {
			continue
		}
		seen[k] = true
		r, ok := ours[k]
		if !ok {
			t.Fatalf("%v: in the kernel's verdicts, not in the census table", k)
		}
		why := ""
		if r.result != resVerified {
			why = reason(r.message, r.program)
		}
		msg := f[8]
		if len(msg) > 200 {
			msg = msg[:200] + "..."
		}
		series[f[1]] = true
		vs = append(vs, toolsVerdict{f[1], f[2], f[3], f[5], f[6], r.result, why, msg})
	}
	if len(vs) == 0 {
		t.Fatal("no kernel verdicts of the tools")
	}
	for k, r := range ours {
		if series[k[0]] && !seen[k] {
			t.Errorf("%v: %s in the census table, not in the kernel's verdicts", k, r.result)
		}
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
	list, err := os.ReadFile(toolsObjectsList)
	if err != nil {
		t.Fatal(err)
	}
	header := append([]string{
		"# census: bpf-census -source tools at " + commit,
		fmt.Sprintf("# objects: public tools at the pins of internal/harness/toolsobj/build.sh, objects.sha256 has SHA-256 %x", sha256.Sum256(list)),
	}, kernels...)

	slices.SortFunc(vs, func(a, b toolsVerdict) int {
		return cmp.Or(compareSeries(a.kernel, b.kernel), cmp.Compare(a.object, b.object), cmp.Compare(a.program, b.program))
	})
	var out strings.Builder
	for _, h := range header {
		out.WriteString(h + "\n")
	}
	out.WriteString(toolsVerdictsHead + "\n")
	for _, v := range vs {
		fmt.Fprintf(&out, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", v.kernel, v.object, v.program, v.kernelResult, v.insns, v.ours, v.reason, v.message)
	}
	if err := os.WriteFile(toolsVerdictsFile, []byte(out.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(toolsAgreementFile, []byte(toolsAgreement(vs)), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestToolsKernelAgreementFile checks that tools-agreement.md is what
// tools-verdicts.tsv says.
func TestToolsKernelAgreementFile(t *testing.T) {
	want := toolsAgreement(readToolsVerdicts(t))
	got, err := os.ReadFile(toolsAgreementFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("%s does not match %s: write both with TestToolsKernelVerdictsFromTables", toolsAgreementFile, toolsVerdictsFile)
	}
}

// TestToolsKernelSoundness fails when the census verifies a program that the
// kernel refuses.
func TestToolsKernelSoundness(t *testing.T) {
	for _, v := range readToolsVerdicts(t) {
		if v.ours == resVerified && v.kernelResult == "refused" {
			t.Errorf("%s %s on %s: recorded as verified, but the kernel refuses it: %s", v.object, v.program, v.kernel, v.message)
		}
	}
}
