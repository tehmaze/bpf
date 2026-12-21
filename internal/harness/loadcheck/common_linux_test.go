//go:build linux

package loadcheck_test

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/internal/harness/loadcheck"
	"github.com/tehmaze/bpf/seccomp"
)

var (
	recMu   sync.Mutex
	recFile *os.File
	recOpen sync.Once
)

func needEBPF(t testing.TB) {
	t.Helper()
	if err := loadcheck.AvailableEBPF(); err != nil {
		t.Skipf("eBPF is not available here, skipping: %v", err)
	}
}

func needSeccomp(t testing.TB) {
	t.Helper()
	if err := loadcheck.AvailableSeccomp(); err != nil {
		t.Skipf("seccomp is not available here, skipping: %v", err)
	}
}

func runningKernel() bpf.KernelVersion {
	k, _ := loadcheck.RunningKernel()
	return k
}

// record fills in the kernel, compares the verdict with the expectation,
// logs the record and appends it to $LOADCHECK_RESULTS. It reports whether
// the record is a disagreement.
func record(t testing.TB, r loadcheck.Record) (disagree bool) {
	t.Helper()
	return emit(t, r, true)
}

// emit is record, with the choice of logging the line: the corpus writes
// more than a thousand records and logs only the interesting ones.
func emit(t testing.TB, r loadcheck.Record, verbose bool) (disagree bool) {
	t.Helper()
	k, rel := loadcheck.RunningKernel()
	r.Kernel, r.Release = k.String(), rel
	if r.Errno != 0 && r.ErrnoName == "" {
		r.ErrnoName = syscall.Errno(r.Errno).Error()
	}
	r.Compare()
	recMu.Lock()
	defer recMu.Unlock()
	if verbose {
		t.Logf("%s %s: %s", r.Suite, r.Feature, describe(r))
	}
	if path := os.Getenv("LOADCHECK_RESULTS"); path != "" {
		recOpen.Do(func() {
			f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
			if err != nil {
				t.Errorf("LOADCHECK_RESULTS: %v", err)
				return
			}
			recFile = f
		})
		if recFile != nil {
			if err := loadcheck.WriteRecord(recFile, r); err != nil {
				t.Errorf("writing result: %v", err)
			}
		}
	}
	return r.Agree != nil && !*r.Agree
}

func describe(r loadcheck.Record) string {
	s := fmt.Sprintf("kernel %s verdict=%s loaded=%v", r.Kernel, r.Verdict, r.Loaded)
	if r.Since != "" {
		s += " since=" + r.Since + " expected=" + r.Expected
	}
	if r.Agree != nil && !*r.Agree {
		s += " DISAGREEMENT"
	}
	if r.Detail != "" {
		s += " (" + r.Detail + ")"
	}
	return s
}

func expectation(since, k bpf.KernelVersion) string {
	if k.AtLeast(since) {
		return loadcheck.VerdictPresent
	}
	return loadcheck.VerdictAbsent
}

func TestMain(m *testing.M) {
	code := m.Run()
	if recFile != nil {
		_ = recFile.Close()
	}
	os.Exit(code)
}

func nativeArch(t testing.TB) seccomp.Arch {
	t.Helper()
	switch runtime.GOARCH {
	case "amd64":
		return seccomp.ArchX86_64
	case "arm64":
		return seccomp.ArchAARCH64
	case "386":
		return seccomp.ArchI386
	case "arm":
		return seccomp.ArchARM
	case "riscv64":
		return seccomp.ArchRISCV64
	}
	t.Skipf("no seccomp architecture for GOARCH %s", runtime.GOARCH)
	return 0
}

// dumpLog writes a verifier log to $LOADCHECK_DUMP_LOGS (when set) as
// <test name>[-<suffix>].log, so that a runner can collect the real logs of
// every kernel.
func dumpLog(t testing.TB, suffix, log string) {
	dir := os.Getenv("LOADCHECK_DUMP_LOGS")
	if dir == "" || log == "" {
		return
	}
	name := strings.NewReplacer("/", "_", " ", "_").Replace(t.Name())
	if suffix != "" {
		name += "-" + suffix
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Errorf("LOADCHECK_DUMP_LOGS: %v", err)
		return
	}
	if err := os.WriteFile(filepath.Join(dir, name+".log"), []byte(log), 0o644); err != nil {
		t.Errorf("LOADCHECK_DUMP_LOGS: %v", err)
	}
}

// load is loadcheck.LoadEBPF, recording the log.
func load(t testing.TB, suffix string, spec loadcheck.ProgramSpec, opts ...loadcheck.Option) (loadcheck.Result, error) {
	t.Helper()
	res, err := loadcheck.LoadEBPF(spec, opts...)
	dumpLog(t, suffix, res.Log)
	return res, err
}
