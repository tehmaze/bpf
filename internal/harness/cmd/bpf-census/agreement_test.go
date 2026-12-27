package main

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tehmaze/bpf/internal/harness/vmrun"
)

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

// ciliumRelease is the Cilium release the CI objects are built from.
const ciliumRelease = "v1.20.6"

// readVerdicts reads kernel-verdicts.tsv: its "#" lines, which name the
// objects and kernels the verdicts are of, and its rows.
func readVerdicts(t *testing.T) (header []string, vs []verdict) {
	t.Helper()
	b, err := os.ReadFile(verdictsFile)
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
			if line != verdictsHead {
				t.Fatalf("%s:%d: columns %q, want %q", verdictsFile, i+1, line, verdictsHead)
			}
			columns = true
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
	return header, vs
}

func writeVerdicts(t *testing.T, header []string, vs []verdict) {
	t.Helper()
	slices.SortFunc(vs, func(a, b verdict) int {
		return cmp.Or(compareSeries(a.kernel, b.kernel), cmp.Compare(a.object, b.object), cmp.Compare(a.program, b.program))
	})
	var b strings.Builder
	for _, h := range header {
		b.WriteString(h + "\n")
	}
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

// objectsLine is the header line that names the objects in dir: the Cilium
// release and the SHA-256 of their names and contents, in name order.
func objectsLine(dir string) (string, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.o"))
	if err != nil {
		return "", err
	}
	if len(files) == 0 {
		return "", fmt.Errorf("no objects in %s", dir)
	}
	slices.Sort(files)
	h := sha256.New()
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return "", err
		}
		_, _ = fmt.Fprintf(h, "%s %d\n", filepath.Base(f), len(b))
		_, _ = h.Write(b)
	}
	return fmt.Sprintf("# objects: Cilium %s CI builds (bpf/complexity-tests), %d files, sha256:%s", ciliumRelease, len(files), hex.EncodeToString(h.Sum(nil))), nil
}

// verdictSeries returns the kernel series of vs, oldest first. The last one
// is the series the net-next builds were judged on.
func verdictSeries(vs []verdict) []string {
	series := make([]string, len(vs))
	for i, v := range vs {
		series[i] = v.kernel
	}
	slices.SortFunc(series, compareSeries)
	return slices.Compact(series)
}

// kernelLines are the header lines that name the kernels the verdicts are
// of: the pinned ci-kernels images of vmrun.
func kernelLines(series ...string) ([]string, error) {
	ks, err := vmrun.Kernels()
	if err != nil {
		return nil, err
	}
	var lines []string
	for _, s := range series {
		k, err := vmrun.Find(ks, s)
		if err != nil {
			return nil, err
		}
		lines = append(lines, fmt.Sprintf("# kernel %s: %s %s@%s", s, k.Tag, vmrun.Image, k.Digest))
	}
	return lines, nil
}

func compareSeries(a, b string) int {
	ka, _ := parseSeries(a)
	kb, _ := parseSeries(b)
	return ka.Compare(kb)
}

// agreement is kernel-agreement.md for vs: per kernel, how many programs
// both the kernel and the census accept, only one of them, both refuse, or
// the kernel refuses and the census leaves unjudged (unverified, timed out
// or not built), and the reasons of the programs only the kernel accepts.
func agreement(vs []verdict) string {
	var kernels []string
	type counts struct{ both, kernelOnly, oursOnly, bothRefuse, unjudged int }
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
		case v.ours == resRefused || v.ours == resRefusedNew:
			c.bothRefuse++
		default:
			c.unjudged++
		}
	}
	slices.SortFunc(kernels, compareSeries)
	var b strings.Builder
	b.WriteString("# The census against the kernel\n\n")
	b.WriteString("Every program of the Cilium CI objects at CI load 0, judged by the census on the kernel its build targets\n")
	b.WriteString("and loaded on that kernel. TestKernelVerdictsFromTables writes this file with kernel-verdicts.tsv.\n\n")
	b.WriteString("| kernel | programs | both accept | only the kernel accepts | only the census accepts | both refuse | the kernel refuses, the census does not judge |\n|---|---|---|---|---|---|---|\n")
	for _, k := range kernels {
		c := per[k]
		fmt.Fprintf(&b, "| %s | %d | %d | %d | %d | %d | %d |\n", k, c.both+c.kernelOnly+c.oursOnly+c.bothRefuse+c.unjudged,
			c.both, c.kernelOnly, c.oursOnly, c.bothRefuse, c.unjudged)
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

// TestKernelVerdictsFromTables writes kernel-verdicts.tsv and
// kernel-agreement.md afresh from a full census table at CI load 0, the
// kernel's verdicts of the same objects (TestCiliumKernelStats) and the
// commit the census ran on. It runs only when all three are given. The files
// are written from these runs only: the test that checks them never changes
// them, so the summary always describes one census run.
func TestKernelVerdictsFromTables(t *testing.T) {
	census, kstats, commit := os.Getenv("BPF_CENSUS_TABLE"), os.Getenv("BPF_CENSUS_KERNEL_STATS"), os.Getenv("BPF_CENSUS_COMMIT")
	if census == "" || kstats == "" || commit == "" {
		t.Skip("set BPF_CENSUS_TABLE, BPF_CENSUS_KERNEL_STATS and BPF_CENSUS_COMMIT to write testdata/kernel-verdicts.tsv afresh")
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
	objects, err := objectsLine(defaultCiliumDir())
	if err != nil {
		t.Fatal(err)
	}
	kernels, err := kernelLines(verdictSeries(vs)...)
	if err != nil {
		t.Fatal(err)
	}
	header := append([]string{"# census: bpf-census -cilium-config ci -cilium-load 0 at " + commit, objects}, kernels...)
	writeVerdicts(t, header, vs)
	if err := os.WriteFile(agreementFile, []byte(agreement(vs)), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestKernelAgreementFile checks that kernel-agreement.md is what
// kernel-verdicts.tsv says.
func TestKernelAgreementFile(t *testing.T) {
	_, vs := readVerdicts(t)
	want := agreement(vs)
	got, err := os.ReadFile(agreementFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("%s does not match %s: write both with TestKernelVerdictsFromTables", agreementFile, verdictsFile)
	}
}

// sampleObject picks the objects of the sample: the first build of every
// program family on every kernel.
var sampleObject = regexp.MustCompile(`^bpf_[a-z]+_(510|61|netnext)_1\.o#0$`)

// slowReason marks the refusals the sample leaves out: they take minutes,
// and a program refused already cannot stop verifying.
const slowReason = "BPF program is too large"

// TestKernelAgreement judges a sample of the Cilium CI objects at CI load 0
// and compares it with kernel-verdicts.tsv. It skips only under the race
// detector and when the object cache directory of defaultCiliumDir does not
// exist, and fails when the objects there are not the ones the file names.
// It fails when a program that
// verified no longer does, or when the census accepts a program the kernel
// refuses. A program that verifies now and did not before is logged: the
// files are then due for a refresh from a full census run.
func TestKernelAgreement(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector makes programs reach the time limit: run it without -race")
	}
	dir := defaultCiliumDir()
	if _, err := os.Stat(dir); err != nil {
		t.Skipf("no Cilium CI objects at %s: %v", dir, err)
	}
	header, vs := readVerdicts(t)
	objects, err := objectsLine(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(header, objects) {
		t.Fatalf("the objects in %s are not those of %s:\n%s\nwant one of\n%s", dir, verdictsFile, objects, strings.Join(header, "\n"))
	}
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
	jobs, err := ciliumJobs(dir, verdictSeries(vs), "ci")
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
	better := 0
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
			better++
		}
	}
	if better > 0 {
		t.Logf("%d programs changed for the better or in reason: refresh %s from a full census run (see doc.go)", better, verdictsFile)
	}
}

// TestKernelAgreementSummary checks agreement on hand-made verdicts.
func TestKernelAgreementSummary(t *testing.T) {
	vs := []verdict{
		{"5.10", "a.o#0", "p", "loaded", 10, resVerified, ""},
		{"5.10", "a.o#0", "q", "loaded", 10, resUnverified, "helper x has no prototype"},
		{"5.10", "a.o#0", "r", "refused", 10, resUnverified, "y"},
		{"5.10", "a.o#0", "s", "refused", 10, resRefused, "z"},
		{"6.1", "b.o#0", "q", "loaded", 10, resUnverified, "helper x has no prototype"},
	}
	got := agreement(vs)
	for _, want := range []string{
		"| 5.10 | 4 | 1 | 1 | 0 | 1 | 1 |",
		"| 6.1 | 1 | 0 | 1 | 0 | 0 | 0 |",
		"| 2 | 1 | 1 | unverified | helper x has no prototype |",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("agreement lacks %q:\n%s", want, got)
		}
	}
}
