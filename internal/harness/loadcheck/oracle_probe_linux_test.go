//go:build linux

package loadcheck_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/internal/harness/loadcheck"
	"github.com/tehmaze/bpf/internal/harness/vmrun"
	"github.com/tehmaze/bpf/kernel"
)

// probeRun is the one run of loadcheck.Probe that the tests of a process
// share: it takes a while, and every test wants the same answer.
var probeRun struct {
	once   sync.Once
	set    *kernel.Set
	report *loadcheck.ProbeReport
	files  map[string][]byte
	took   time.Duration
	err    error
}

func runProbe(t *testing.T) (*kernel.Set, *loadcheck.ProbeReport) {
	t.Helper()
	needEBPF(t)
	probeRun.once.Do(func() {
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		probeRun.set, probeRun.report, probeRun.files, probeRun.err = loadcheck.ProbeRecorded(ctx, loadcheck.ProbeOptions{
			Log: testLogWriter{t},
		})
		probeRun.took = time.Since(start)
		dumpProbe()
	})
	if probeRun.err != nil {
		t.Fatalf("Probe: %v", probeRun.err)
	}
	return probeRun.set, probeRun.report
}

// testLogWriter writes the progress of Probe to the test log.
type testLogWriter struct{ t *testing.T }

func (w testLogWriter) Write(p []byte) (int, error) {
	w.t.Log(strings.TrimRight(string(p), "\n"))
	return len(p), nil
}

// dumpProbe writes the recordings, the set and the report to
// $LOADCHECK_DUMP_LOGS/probe, where bpf-loadcheck run -dump-logs collects
// them (see testdata/probe/gen.sh).
func dumpProbe() {
	dir := os.Getenv("LOADCHECK_DUMP_LOGS")
	if dir == "" || probeRun.err != nil {
		return
	}
	dir = filepath.Join(dir, "probe")
	if os.MkdirAll(dir, 0o755) != nil {
		return
	}
	for name, raw := range probeRun.files {
		_ = os.WriteFile(filepath.Join(dir, name), raw, 0o644)
	}
	if raw, err := json.MarshalIndent(probeRun.set, "", "  "); err == nil {
		_ = os.WriteFile(filepath.Join(dir, "set.json.txt"), raw, 0o644)
	}
	if raw, err := json.MarshalIndent(probeRun.report, "", "  "); err == nil {
		_ = os.WriteFile(filepath.Join(dir, "report.json.txt"), raw, 0o644)
	}
}

// An exception explains one difference between the probed set and
// kernel.Mainline on a kernel series.
type exception struct {
	key     string
	kernels []string // series, or "*"
	probed  kernel.State
	reason  string
}

func (e exception) covers(key, series string, probed kernel.State) bool {
	return e.key == key && e.probed == probed && (slices.Contains(e.kernels, "*") || slices.Contains(e.kernels, series))
}

// loadExceptions reads kernel/testdata/mainline_exceptions.txt: one
// exception per line, "key | kernels | probed state | reason", with #
// comments and blank lines.
func loadExceptions(t *testing.T) []exception {
	t.Helper()
	f, err := os.Open(repoPath("kernel", "testdata", "mainline_exceptions.txt"))
	if err != nil {
		t.Fatalf("exceptions: %v", err)
	}
	defer func() { _ = f.Close() }()
	var out []exception
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.SplitN(line, "|", 4)
		if len(fields) != 4 {
			t.Fatalf("mainline_exceptions.txt:%d: want key | kernels | state | reason", n)
		}
		e := exception{key: strings.TrimSpace(fields[0]), reason: strings.TrimSpace(fields[3])}
		for _, k := range strings.Split(fields[1], ",") {
			e.kernels = append(e.kernels, strings.TrimSpace(k))
		}
		switch s := strings.TrimSpace(fields[2]); s {
		case "present":
			e.probed = kernel.Present
		case "absent":
			e.probed = kernel.Absent
		case "unknown":
			e.probed = kernel.Unknown
		default:
			t.Fatalf("mainline_exceptions.txt:%d: state %q", n, s)
		}
		if e.reason == "" {
			t.Fatalf("mainline_exceptions.txt:%d: an exception needs a reason", n)
		}
		out = append(out, e)
	}
	return out
}

// compared reports whether a key of a difference is one the probe and the
// mainline tables both speak of: the global categories. The per-type helper
// and attach records have no mainline data, and neither do the user
// notification features.
func compared(key string) bool {
	switch {
	case strings.HasPrefix(key, "seccompNotify:"):
		return false
	case strings.HasPrefix(key, "syscall:"):
		// Only the architecture the kernel runs is probed.
		return strings.HasPrefix(key, "syscall:"+runtimeArch()+":")
	case strings.HasPrefix(key, "helper:"), strings.HasPrefix(key, "attach:"):
		return strings.Count(key, ":") == 1
	case strings.HasPrefix(key, "limit:"):
		return key == "limit:max_insns"
	}
	return true
}

// TestProbeMatchesMainline is oracle 3: on a mainline kernel, the probed set
// equals kernel.Mainline of its series on every entry the mainline tables
// cover. A difference is a failure unless mainline_exceptions.txt lists it
// with a reason (a config option that the kernel image leaves out, a fix
// that a stable series backported, a probe that cannot decide).
func TestProbeMatchesMainline(t *testing.T) {
	set, report := runProbe(t)
	k := runningKernel()
	series := fmt.Sprintf("%d.%d", k.Major, k.Minor)
	t.Logf("kernel %s (%s): %d probes in %v", series, report.Release, len(report.Results), probeRun.took.Round(time.Second))

	byState := map[kernel.State]int{}
	for _, r := range report.Results {
		byState[r.State]++
	}
	t.Logf("results: %d present, %d absent, %d unknown", byState[kernel.Present], byState[kernel.Absent], byState[kernel.Unknown])

	// kernel.Mainline and mainline_exceptions.txt describe the pinned
	// ci-kernels builds of internal/harness/vmrun/kernels.txt. Another kernel of
	// the same series (a distro or cloud kernel, such as a CI runner's) has
	// its own configuration and backports, which its profile describes. On
	// such a kernel every check still runs, but a difference from Mainline
	// is a skipped subtest that names it, not a failure.
	pinned := pinnedMainline(t, report.Release)
	if !pinned {
		t.Logf("kernel %s is not a pinned mainline kernel: differences from Mainline are skipped, not failed", report.Release)
	}

	mainline := kernel.Mainline(bpf.KernelVersion{Major: k.Major, Minor: k.Minor})
	exceptions := loadExceptions(t)
	used := make([]bool, len(exceptions))
	explained, skipped, unexplained := 0, 0, 0
	for _, d := range set.Diff(mainline) {
		if !compared(d.Key) || d.B == kernel.Unknown {
			continue
		}
		matched := -1
		for i, e := range exceptions {
			if e.covers(d.Key, series, d.A) {
				matched, used[i] = i, true
				break
			}
		}
		detail := ""
		if r, ok := report.Result(d.Key); ok {
			detail = fmt.Sprintf("errno %v: %s", r.Errno, r.Detail)
		}
		if note, ok := set.Notes()[d.Key]; ok && detail == "" {
			detail = note
		}
		if matched >= 0 {
			explained++
			t.Logf("explained: %s: probe %v, mainline %v (%s)", d.Key, d.A, d.B, exceptions[matched].reason)
			continue
		}
		if !pinned {
			skipped++
			t.Run(d.Key, func(t *testing.T) {
				t.Skipf("not part of kernel %s: probe says %v, mainline %v says %v (%s)", report.Release, d.A, series, d.B, detail)
			})
			continue
		}
		unexplained++
		t.Errorf("%s: probe says %v, mainline %v says %v (%s): add it to kernel/testdata/mainline_exceptions.txt with a reason, or fix the probe",
			d.Key, d.A, series, d.B, detail)
	}
	for i, e := range exceptions {
		if !used[i] && (slices.Contains(e.kernels, series) || slices.Contains(e.kernels, "*")) {
			t.Logf("exception does not apply on %s: %s | %v", series, e.key, e.probed)
		}
	}
	t.Logf("%d differences explained, %d skipped, %d not", explained, skipped, unexplained)
}

// TestProbeCanaries checks that an ID no kernel has comes out absent from
// every category: a probe that cannot tell would say Unknown or Present.
func TestProbeCanaries(t *testing.T) {
	_, report := runProbe(t)
	for _, key := range []string{"helper:99999", "map:9999", "prog:9999"} {
		r, ok := report.Result(key)
		switch {
		case !ok:
			t.Errorf("%s: no result", key)
		case r.State != kernel.Absent:
			t.Errorf("%s: %v (%s), want absent", key, r.State, r.Detail)
		}
	}
}

// TestProbeSetShape checks what Probe puts into the set besides the
// features: the kernel it ran on and the notes for what it left Unknown.
func TestProbeSetShape(t *testing.T) {
	set, report := runProbe(t)
	if set.Name() != "probe" || set.Release() != report.Release || set.Release() == "" {
		t.Errorf("set %q, release %q, report release %q", set.Name(), set.Release(), report.Release)
	}
	if set.Kernel() != runningKernel() {
		t.Errorf("kernel %v, running %v", set.Kernel(), runningKernel())
	}
	if _, ok := set.Mainline(); ok {
		t.Error("a probed set claims to be a mainline one")
	}
	// A result that is Unknown has the reason in the notes.
	for _, r := range report.Results {
		if r.State != kernel.Unknown || strings.HasPrefix(r.Key, "helper:") && strings.Count(r.Key, ":") > 1 {
			continue
		}
		if set.Notes()[r.Key] == "" {
			t.Errorf("%s is unknown and has no note", r.Key)
		}
	}
	// The set survives its own codec.
	raw, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	var back kernel.Set
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if d := set.Diff(&back); len(d) != 0 {
		t.Errorf("JSON round trip differs: %v", d[:min(5, len(d))])
	}
}

// runtimeArch names the architecture of the system call tables that the
// tests run on.
func runtimeArch() string {
	switch runtime.GOARCH {
	case "amd64":
		return "x86_64"
	case "386":
		return "i386"
	case "arm64":
		return "aarch64"
	}
	return runtime.GOARCH
}

// pinnedMainline reports whether release is the exact release of one of the
// pinned mainline kernels.
func pinnedMainline(t *testing.T, release string) bool {
	t.Helper()

	ks, err := vmrun.Kernels()
	if err != nil {
		t.Fatal(err)
	}

	for _, k := range ks {
		if release == k.Release() {
			return true
		}
	}

	return false
}

// targetedHelperTypes are the names that the probe keys the helpers of the
// attach-target program types by ("helper:fentry:get_func_ip").
var targetedHelperTypes = []string{"fentry", "fexit", "tp_btf", "lsm"}

// TestOracleTargetedHelpers records, for the program types that need an
// attach target, which helpers the probe found each may call. There is no
// table to compare with: the records are evidence for the verifier's
// per-type helper lists. A kernel without vmlinux BTF, or without the type,
// has no such results.
func TestOracleTargetedHelpers(t *testing.T) {
	_, report := runProbe(t)
	counts := map[string]int{}
	for _, r := range report.Results {
		parts := strings.SplitN(r.Key, ":", 3)
		if len(parts) != 3 || parts[0] != "helper" || !slices.Contains(targetedHelperTypes, parts[1]) {
			continue
		}
		verdict := loadcheck.VerdictInconclusive
		switch r.State {
		case kernel.Present:
			verdict = loadcheck.VerdictPresent
		case kernel.Absent:
			verdict = loadcheck.VerdictAbsent
		}
		counts[parts[1]+" "+verdict]++
		emit(t, loadcheck.Record{
			Suite: "helper-target", Feature: r.Key, Verdict: verdict,
			Errno: int(r.Errno), Detail: r.Detail,
		}, false)
	}
	t.Logf("targeted helper results: %v", counts)
}
