//go:build linux

package loadcheck_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/features"
	"github.com/tehmaze/bpf/internal/harness/loadcheck"
)

// seccompRun is the one run of the seccomp probes of the process: it starts
// children, and every test wants the same answer.
var seccompRun struct {
	once    sync.Once
	results []loadcheck.ProbeResult
	err     error
}

// seccompResults returns the results of the shared seccomp probes by key.
func seccompResults(t testing.TB) map[string]loadcheck.ProbeResult {
	t.Helper()
	seccompRun.once.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		seccompRun.results, _, seccompRun.err = loadcheck.RunSeccompProbe(ctx)
	})
	if seccompRun.err != nil {
		t.Fatalf("seccomp probes: %v", seccompRun.err)
	}
	m := map[string]loadcheck.ProbeResult{}
	for _, r := range seccompRun.results {
		m[r.Key] = r
	}
	return m
}

// TestProbeSeccompNotify checks the user notification features against the
// releases that introduced them: the sizes call with SECCOMP_RET_USER_NOTIF
// (5.0), the CONTINUE flag (5.5) and ADDFD (5.9).
func TestProbeSeccompNotify(t *testing.T) {
	needSeccomp(t)
	res := seccompResults(t)
	k := kernel()
	for _, n := range []struct {
		feature features.SeccompNotify
		since   bpf.KernelVersion
	}{
		{features.NotifySizes, bpf.KernelVersion{Major: 5, Minor: 0}},
		{features.NotifyContinue, bpf.KernelVersion{Major: 5, Minor: 5}},
		{features.NotifyAddFD, bpf.KernelVersion{Major: 5, Minor: 9}},
	} {
		r, ok := res["seccompNotify:"+n.feature.String()]
		want := features.Absent
		if k.AtLeast(n.since) {
			want = features.Present
		}
		switch {
		case !ok:
			t.Errorf("%v: no result", n.feature)
		case r.State != want:
			t.Errorf("%v: %v (%s), want %v on %v", n.feature, r.State, r.Detail, want, k)
		default:
			t.Logf("%v: %v (%s)", n.feature, r.State, r.Detail)
		}
	}
}

// knownMethodDifferences are the calls whose answer depends on how they are
// asked, which no method can help.
var knownMethodDifferences = map[string]string{
	"syscall:x86_64:memfd_secret": "the call is built, so tracefs and kallsyms have it, but it answers ENOSYS until secretmem.enable is set (Linux 5.14 to 6.4), so the execution takes it for absent",
}

// TestProbeSyscallMethodsAgree runs the three methods of finding system
// calls and compares them: wherever two methods decide, they must say the
// same. Kallsyms only decides where it finds the entry point, and the
// execution leaves a few calls alone and falls back on tracefs for them.
func TestProbeSyscallMethodsAgree(t *testing.T) {
	if os.Getenv("LOADCHECK_DISPOSABLE_KERNEL") != "1" {
		t.Skip("the execution method runs only on a disposable kernel (LOADCHECK_DISPOSABLE_KERNEL=1)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	methods := []loadcheck.SyscallMethod{loadcheck.SyscallTracefs, loadcheck.SyscallKallsyms, loadcheck.SyscallExecute}
	byMethod := map[loadcheck.SyscallMethod]map[string]loadcheck.ProbeResult{}
	for _, m := range methods {
		start := time.Now()
		res, _, err := loadcheck.RunSyscallProbe(ctx, m)
		if err != nil {
			t.Fatalf("%v: %v", m, err)
		}
		t.Logf("%v: %d results in %v", m, len(res), time.Since(start).Round(time.Millisecond))
		by := map[string]loadcheck.ProbeResult{}
		counts := map[features.State]int{}
		for _, r := range res {
			by[r.Key] = r
			counts[r.State]++
		}
		byMethod[m] = by
		t.Logf("%v: %d present, %d absent, %d unknown", m, counts[features.Present], counts[features.Absent], counts[features.Unknown])
	}
	keys := make([]string, 0, len(byMethod[loadcheck.SyscallTracefs]))
	for k := range byMethod[loadcheck.SyscallTracefs] {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	disagreements := 0
	for _, key := range keys {
		if reason, known := knownMethodDifferences[key]; known {
			t.Logf("%s: known difference: %s", key, reason)
			continue
		}
		var decided []loadcheck.SyscallMethod
		for _, m := range methods {
			if byMethod[m][key].State != features.Unknown {
				decided = append(decided, m)
			}
		}
		for _, m := range decided[1:] {
			a, b := byMethod[decided[0]][key], byMethod[m][key]
			if a.State != b.State {
				disagreements++
				t.Errorf("%s: %v says %v (%s), %v says %v (%s)", key, decided[0], a.State, a.Detail, m, b.State, b.Detail)
			}
		}
	}
	t.Logf("%d calls compared, %d disagreements", len(keys), disagreements)
}

// TestProbeExecuteRefuses checks that the execution method does not run
// without LOADCHECK_DISPOSABLE_KERNEL=1, in Probe, in the probe of its part
// and in the helper it would start.
func TestProbeExecuteRefuses(t *testing.T) {
	t.Setenv("LOADCHECK_DISPOSABLE_KERNEL", "")
	_, _, err := loadcheck.Probe(context.Background(), loadcheck.ProbeOptions{Syscalls: loadcheck.SyscallExecute})
	if !errors.Is(err, loadcheck.ErrNotDisposableKernel) {
		t.Errorf("Probe: %v, want ErrNotDisposableKernel", err)
	}
	if _, _, err := loadcheck.RunSyscallProbe(context.Background(), loadcheck.SyscallExecute); !errors.Is(err, loadcheck.ErrNotDisposableKernel) {
		t.Errorf("the syscall part: %v, want ErrNotDisposableKernel", err)
	}
	// The helper checks too: a copy of this binary marked as the helper
	// stops at once.
	for _, v := range []string{"", "0", "yes"} {
		cmd := exec.Command("/proc/self/exe")
		cmd.Env = append(os.Environ(), "LOADCHECK_SYSCALL_CHILD=1", "LOADCHECK_DISPOSABLE_KERNEL="+v)
		cmd.Stdin = strings.NewReader("39\n")
		out, err := cmd.CombinedOutput()
		if err == nil || strings.Contains(string(out), "ready") {
			t.Errorf("helper with LOADCHECK_DISPOSABLE_KERNEL=%q ran: %v %q", v, err, out)
		}
	}
}

// TestProbeSeccompEvidence writes the raw evidence of this kernel to
// $LOADCHECK_DUMP_LOGS/probe-seccomp, where testdata/probe-seccomp/gen.sh
// collects it.
func TestProbeSeccompEvidence(t *testing.T) {
	dir := os.Getenv("LOADCHECK_DUMP_LOGS")
	if dir == "" {
		t.Skip("LOADCHECK_DUMP_LOGS is not set")
	}
	needSeccomp(t)
	files, err := loadcheck.SeccompEvidence(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	dir = filepath.Join(dir, "probe-seccomp")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, raw := range files {
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("wrote %d files to %s", len(files), dir)
}
