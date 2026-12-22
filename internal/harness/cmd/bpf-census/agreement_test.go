package main

import (
	"bytes"
	"cmp"
	"flag"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite testdata/kernel-verdicts.tsv and kernel-agreement.md from what the test finds")

const (
	verdictsFile  = "testdata/kernel-verdicts.tsv"
	agreementFile = "testdata/kernel-agreement.md"
	verdictsHead  = "kernel\tobject\tprogram\tkernel_result\tkernel_insns\tours\treason"
)

// A verdict is one row of kernel-verdicts.tsv: what the kernel and the
// census made of one program of a Cilium CI object at CI load 0.
type verdict struct {
	kernel, object, program string

	// kernelResult is "loaded" or "refused", and kernelInsns the
	// instructions the kernel's verifier processed.
	kernelResult string
	kernelInsns  int

	// ours is the census result, and reason the census message with the
	// details that differ between programs taken out.
	ours, reason string
}

func (v verdict) kernelAccepts() bool { return v.kernelResult == "loaded" }
func (v verdict) weAccept() bool      { return v.ours == resVerified }

func readVerdicts(t *testing.T) []verdict {
	t.Helper()
	b, err := os.ReadFile(verdictsFile)
	if err != nil {
		t.Fatal(err)
	}
	var vs []verdict
	for i, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		if i == 0 {
			if line != verdictsHead {
				t.Fatalf("%s: header %q, want %q", verdictsFile, line, verdictsHead)
			}
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 7 {
			t.Fatalf("%s:%d: %d fields, want 7", verdictsFile, i+1, len(f))
		}
		n, err := strconv.Atoi(f[4])
		if err != nil {
			t.Fatalf("%s:%d: kernel_insns: %v", verdictsFile, i+1, err)
		}
		vs = append(vs, verdict{f[0], f[1], f[2], f[3], n, f[5], f[6]})
	}
	return vs
}

func writeVerdicts(t *testing.T, vs []verdict) {
	t.Helper()
	slices.SortFunc(vs, func(a, b verdict) int {
		return cmp.Or(compareSeries(a.kernel, b.kernel), cmp.Compare(a.object, b.object), cmp.Compare(a.program, b.program))
	})
	var b strings.Builder
	b.WriteString(verdictsHead + "\n")
	for _, v := range vs {
		fmt.Fprintf(&b, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n", v.kernel, v.object, v.program, v.kernelResult, v.kernelInsns, v.ours, v.reason)
	}
	if err := os.MkdirAll("testdata", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(verdictsFile, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

func compareSeries(a, b string) int {
	ka, _ := parseSeries(a)
	kb, _ := parseSeries(b)
	return ka.Compare(kb)
}

// agreement is kernel-agreement.md for vs: per kernel, how many programs
// both the kernel and the census accept, only one of them or neither, and
// the reasons of the programs only the kernel accepts.
func agreement(vs []verdict) string {
	var kernels []string
	type counts struct{ both, kernelOnly, oursOnly, neither int }
	per := map[string]*counts{}
	type gap struct {
		ours, reason string
		n            map[string]int
		total        int
	}
	gaps := map[[2]string]*gap{}
	for _, v := range vs {
		c := per[v.kernel]
		if c == nil {
			c = &counts{}
			per[v.kernel] = c
			kernels = append(kernels, v.kernel)
		}
		switch {
		case v.kernelAccepts() && v.weAccept():
			c.both++
		case v.kernelAccepts():
			c.kernelOnly++
			k := [2]string{v.ours, v.reason}
			g := gaps[k]
			if g == nil {
				g = &gap{ours: v.ours, reason: v.reason, n: map[string]int{}}
				gaps[k] = g
			}
			g.n[v.kernel]++
			g.total++
		case v.weAccept():
			c.oursOnly++
		default:
			c.neither++
		}
	}
	slices.SortFunc(kernels, compareSeries)
	var b strings.Builder
	b.WriteString("# The census against the kernel\n\n")
	b.WriteString("Every program of the Cilium CI objects at CI load 0, judged by the census on the kernel its build targets\n")
	b.WriteString("and loaded on that kernel. TestKernelAgreement writes this file from kernel-verdicts.tsv.\n\n")
	b.WriteString("| kernel | programs | both accept | only the kernel accepts | only the census accepts | both refuse |\n|---|---|---|---|---|---|\n")
	for _, k := range kernels {
		c := per[k]
		fmt.Fprintf(&b, "| %s | %d | %d | %d | %d | %d |\n", k, c.both+c.kernelOnly+c.oursOnly+c.neither, c.both, c.kernelOnly, c.oursOnly, c.neither)
	}
	list := make([]*gap, 0, len(gaps))
	for _, g := range gaps {
		list = append(list, g)
	}
	slices.SortFunc(list, func(a, b *gap) int {
		return cmp.Or(cmp.Compare(b.total, a.total), cmp.Compare(a.ours, b.ours), cmp.Compare(a.reason, b.reason))
	})
	b.WriteString("\n## Programs only the kernel accepts, by reason\n\n| programs | " + strings.Join(kernels, " | ") + " | census result | reason |\n|---|" + strings.Repeat("---|", len(kernels)) + "---|---|\n")
	for _, g := range list {
		cells := make([]string, len(kernels))
		for i, k := range kernels {
			cells[i] = strconv.Itoa(g.n[k])
		}
		fmt.Fprintf(&b, "| %d | %s | %s | %s |\n", g.total, strings.Join(cells, " | "), g.ours, cell(g.reason))
	}
	return b.String()
}

// TestKernelVerdictsFromTables writes kernel-verdicts.tsv afresh from a
// full census table (-cilium-config ci) and the kernel's verdicts of the
// same objects (TestCiliumKernelStats). It runs only when both are given.
func TestKernelVerdictsFromTables(t *testing.T) {
	census, kstats := os.Getenv("BPF_CENSUS_TABLE"), os.Getenv("BPF_CENSUS_KERNEL_STATS")
	if census == "" || kstats == "" {
		t.Skip("set BPF_CENSUS_TABLE and BPF_CENSUS_KERNEL_STATS to write testdata/kernel-verdicts.tsv afresh")
	}
	rows, err := readTable(census)
	if err != nil {
		t.Fatal(err)
	}
	ours := map[[3]string]row{}
	for _, r := range rows {
		if r.source == "cilium-ci" && strings.HasSuffix(r.object, "#0") {
			ours[[3]string{r.kernel, r.object, r.program}] = r
		}
	}
	b, err := os.ReadFile(kstats)
	if err != nil {
		t.Fatal(err)
	}
	var vs []verdict
	for _, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		// series object program type loader result insns limit total_states peak_states errno note
		f := strings.Split(line, "\t")
		if len(f) < 7 || f[0] == "series" {
			continue
		}
		k := [3]string{f[0], f[1], f[2]}
		r, ok := ours[k]
		if !ok {
			t.Fatalf("%v: in the kernel's verdicts, not in the census table", k)
		}
		delete(ours, k)
		n, _ := strconv.Atoi(f[6])
		why := ""
		if r.result != resVerified {
			why = reason(r.message, r.program)
		}
		vs = append(vs, verdict{f[0], f[1], f[2], f[5], n, r.result, why})
	}
	if len(ours) > 0 {
		t.Fatalf("%d programs of the census table have no kernel verdict", len(ours))
	}
	writeVerdicts(t, vs)
	if err := os.WriteFile(agreementFile, []byte(agreement(vs)), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestKernelAgreementFile checks that kernel-agreement.md is what
// kernel-verdicts.tsv says.
func TestKernelAgreementFile(t *testing.T) {
	want := agreement(readVerdicts(t))
	got, err := os.ReadFile(agreementFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		if *update {
			if err := os.WriteFile(agreementFile, []byte(want), 0o644); err != nil {
				t.Fatal(err)
			}
			return
		}
		t.Errorf("%s does not match %s: run go test -run TestKernelAgreement -update", agreementFile, verdictsFile)
	}
}

// sampleObject picks the objects of the sample: the first build of every
// program family on every kernel.
var sampleObject = regexp.MustCompile(`^bpf_[a-z]+_(510|61|netnext)_1\.o#0$`)

// slowReason marks the refusals the sample leaves out: they take minutes,
// and a program refused already cannot stop verifying.
const slowReason = "BPF program is too large"

// TestKernelAgreement judges a sample of the Cilium CI objects at CI load 0
// and compares it with kernel-verdicts.tsv. It fails when a program that
// verified no longer does, or when the census accepts a program the kernel
// refuses. A program that verifies now and did not before is logged; -update
// records it.
func TestKernelAgreement(t *testing.T) {
	dir := defaultCiliumDir()
	if _, err := os.Stat(dir); err != nil {
		t.Skipf("no Cilium CI objects at %s: %v", dir, err)
	}
	vs := readVerdicts(t)
	for _, v := range vs {
		if v.weAccept() && !v.kernelAccepts() {
			t.Errorf("%s %s on %s: recorded as verified, but the kernel refuses it", v.object, v.program, v.kernel)
		}
	}
	type key = [3]string
	want := map[key]*verdict{}
	only := map[string]map[string]bool{} // object#load on kernel -> programs
	for i := range vs {
		v := &vs[i]
		if !sampleObject.MatchString(v.object) || strings.Contains(v.reason, slowReason) {
			continue
		}
		want[key{v.kernel, v.object, v.program}] = v
		o := v.object + "\t" + v.kernel
		if only[o] == nil {
			only[o] = map[string]bool{}
		}
		only[o][v.program] = true
	}
	if len(want) == 0 {
		t.Fatal("the sample is empty")
	}
	jobs, err := ciliumJobs(dir, []string{"5.10", "6.1", "7.3"}, "ci")
	if err != nil {
		t.Fatal(err)
	}
	var (
		mu  sync.Mutex
		got = map[key]row{}
		wg  sync.WaitGroup
		sem = make(chan struct{}, 4)
	)
	start := time.Now()
	for _, j := range jobs {
		j.only = only[j.name()+"\t"+j.kernel]
		if j.only == nil {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			var b bytes.Buffer
			if err := judge(&b, j, 0, time.Minute); err != nil {
				t.Errorf("%s on %s: %v", j.name(), j.kernel, err)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			for _, line := range strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n") {
				f := strings.Split(line, "\t")
				if len(f) < 7 {
					continue
				}
				got[key{f[4], f[1], f[2]}] = row{f[0], f[1], f[2], f[3], f[4], f[5], f[6], ""}
			}
		}()
	}
	wg.Wait()
	t.Logf("judged %d programs in %v", len(got), time.Since(start).Round(time.Millisecond))
	changed := false
	for k, v := range want {
		r, ok := got[k]
		switch {
		case !ok:
			t.Errorf("%s %s on %s: not judged; is the program gone from the object?", v.object, v.program, v.kernel)
		case r.result == resVerified && !v.kernelAccepts():
			t.Errorf("%s %s on %s: verified, but the kernel refuses it", v.object, v.program, v.kernel)
		case v.weAccept() && r.result != resVerified:
			t.Errorf("%s %s on %s: verified before, now %s: %s", v.object, v.program, v.kernel, r.result, r.message)
		case r.result != v.ours || (r.result != resVerified && reason(r.message, r.program) != v.reason):
			t.Logf("%s %s on %s: %s (%s) before, now %s (%s)", v.object, v.program, v.kernel, v.ours, v.reason, r.result, reason(r.message, r.program))
			if r.result == resVerified {
				v.ours, v.reason = r.result, ""
			} else {
				v.ours, v.reason = r.result, reason(r.message, r.program)
			}
			changed = true
		}
	}
	if changed {
		if !*update {
			t.Log("some results changed for the better or in reason: run go test -run TestKernelAgreement -update to record them")
			return
		}
		if t.Failed() {
			t.Fatal("not updating while the test fails")
		}
		writeVerdicts(t, vs)
		if err := os.WriteFile(agreementFile, []byte(agreement(vs)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// TestKernelAgreementSummary checks agreement on hand-made verdicts.
func TestKernelAgreementSummary(t *testing.T) {
	vs := []verdict{
		{"5.10", "a.o#0", "p", "loaded", 10, resVerified, ""},
		{"5.10", "a.o#0", "q", "loaded", 10, resUnverified, "helper x has no prototype"},
		{"5.10", "a.o#0", "r", "refused", 10, resUnverified, "y"},
		{"6.1", "b.o#0", "q", "loaded", 10, resUnverified, "helper x has no prototype"},
	}
	got := agreement(vs)
	for _, want := range []string{
		"| 5.10 | 3 | 1 | 1 | 0 | 1 |",
		"| 6.1 | 1 | 0 | 1 | 0 | 0 |",
		"| 2 | 1 | 1 | unverified | helper x has no prototype |",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("agreement lacks %q:\n%s", want, got)
		}
	}
}
