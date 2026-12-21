//go:build linux

package loadcheck_test

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/cbpf"
	"github.com/tehmaze/bpf/internal/harness/loadcheck"
	"github.com/tehmaze/bpf/seccomp"
	"github.com/tehmaze/bpf/support/kernel"
)

// loadSeccomp loads prog and turns the answer into a record.
func loadSeccompRecord(t *testing.T, suite, feature string, prog []cbpf.RawInstruction, flags uint32) (loadcheck.Record, loadcheck.Result) {
	t.Helper()
	res, err := loadcheck.LoadSeccomp(prog, flags)
	if err != nil {
		t.Fatalf("%s: %v", feature, err)
	}
	rec := loadcheck.Record{Suite: suite, Feature: feature, Loaded: res.Loaded, Errno: int(res.Errno)}
	if res.Loaded {
		rec.Verdict = loadcheck.VerdictPresent
	} else {
		rec.Verdict = loadcheck.VerdictAbsent
		rec.Detail = res.Errno.Error() + " " + res.Log
	}
	return rec, res
}

func maxSince(p *seccomp.Policy) bpf.KernelVersion {
	since := seccomp.ActionSince(p.DefaultAction)
	for _, a := range []seccomp.Action{p.BadArchAction} {
		if v := seccomp.ActionSince(a); v.Compare(since) > 0 {
			since = v
		}
	}
	for _, r := range p.Rules {
		if v := seccomp.ActionSince(r.Action); v.Compare(since) > 0 {
			since = v
		}
	}
	return since
}

// TestOracleSeccompPolicies compiles every OCI policy of the test data for
// this machine and installs it. The kernel checks only the instructions, not
// the actions they return, so each filter must load on every kernel (see
// TestOracleSeccompActions for what the kernel does with the actions).
func TestOracleSeccompPolicies(t *testing.T) {
	needSeccomp(t)
	files, _ := filepath.Glob(repoPath("seccomp", "testdata", "libseccomp", "*.oci.json"))
	if len(files) == 0 {
		t.Fatal("no seccomp/testdata/libseccomp/*.oci.json")
	}
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".oci.json")
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			p, err := seccomp.ParseOCI(data)
			if err != nil {
				t.Fatal(err)
			}
			prog, err := p.Compile()
			if err != nil {
				t.Fatal(err)
			}
			if err := seccomp.ValidateFilter(prog); err != nil {
				t.Fatalf("our own validator rejects the compiled policy: %v", err)
			}
			rec, res := loadSeccompRecord(t, "seccomp-policy", "seccomp-policy:"+name, prog, 0)
			rec.Expected = loadcheck.VerdictPresent
			rec.Detail += " (" + strconv.Itoa(len(prog)) + " instructions; newest action needs " + maxSince(p).String() + ")"
			if record(t, rec) {
				t.Errorf("%s: %d instructions rejected by kernel %v: %v", name, len(prog), runningKernel(), res.Errno)
			}
		})
	}
}

// The libseccomp fixtures are little-endian.
func TestOracleSeccompFixtures(t *testing.T) {
	needSeccomp(t)
	if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
		t.Skip("the fixtures are little-endian")
	}
	bins, _ := filepath.Glob(repoPath("seccomp", "testdata", "libseccomp", "*.bin"))
	kbins, _ := filepath.Glob(repoPath("seccomp", "testdata", "kernel", "*.bin"))
	bins = append(bins, kbins...)
	if len(bins) == 0 {
		t.Fatal("no .bin fixtures")
	}
	for _, f := range bins {
		name := filepath.Base(filepath.Dir(f)) + "/" + strings.TrimSuffix(filepath.Base(f), ".bin")
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			prog, err := cbpf.Decode(raw, binary.LittleEndian)
			if err != nil {
				t.Fatal(err)
			}
			rec, res := loadSeccompRecord(t, "seccomp-fixture", "seccomp-fixture:"+name, prog, 0)
			rec.Expected = loadcheck.VerdictPresent
			if record(t, rec) {
				t.Errorf("%s: rejected by kernel %v: %v", name, runningKernel(), res.Errno)
			}
		})
	}
}

// TestOracleSeccompActions compares ActionSince with what the shared probe of
// loadcheck.Probe makes of the kernel's own list of the actions it supports
// (/proc/sys/kernel/seccomp/actions_avail, Linux 4.14 and later). The load
// itself says nothing here: the kernel does not look at the values a filter
// returns when it is installed, so a filter that returns an action from the
// future loads (and is killed the first time it runs). That is checked too,
// as it is what the kernel really does.
func TestOracleSeccompActions(t *testing.T) {
	needSeccomp(t)
	k := runningKernel()
	probed := seccompResults(t)
	avail, listed := loadcheck.SeccompActions()
	t.Logf("kernel %v lists %v (file present: %v)", k, avail, listed)
	actions := []struct {
		name string
		act  seccomp.Action
	}{
		{"kill_process", seccomp.ActKillProcess}, {"kill_thread", seccomp.ActKillThread},
		{"trap", seccomp.ActTrap}, {"errno", seccomp.ActErrno(1)}, {"user_notif", seccomp.ActNotify},
		{"trace", seccomp.ActTrace(1)}, {"log", seccomp.ActLog}, {"allow", seccomp.ActAllow},
	}
	for _, a := range actions {
		t.Run(a.name, func(t *testing.T) {
			since := seccomp.ActionSince(a.act)
			rec := loadcheck.Record{Suite: "seccomp-action", Feature: "seccomp-action:" + a.name, Since: since.String(), Expected: expectation(since, k)}
			pr := probed["seccompAction:"+a.name]
			switch pr.State {
			case kernel.Present:
				rec.Verdict = loadcheck.VerdictPresent
			case kernel.Absent:
				rec.Verdict = loadcheck.VerdictAbsent
			default:
				rec.Verdict = loadcheck.VerdictInconclusive
			}
			prog := []cbpf.RawInstruction{{Op: 0x06, K: uint32(a.act)}} // ret #action
			res, err := loadcheck.LoadSeccomp(prog, 0)
			if err != nil {
				t.Fatal(err)
			}
			rec.Loaded, rec.Errno = res.Loaded, int(res.Errno)
			rec.Detail = "probe: " + pr.Detail
			if !res.Loaded {
				t.Errorf("a filter returning %s was rejected at load: %v", a.name, res.Errno)
			}
			if record(t, rec) {
				t.Errorf("ActionSince(%s) = %v, but kernel %v %s it (%s)", a.name, since, k, map[string]string{"present": "has", "absent": "does not have"}[rec.Verdict], pr.Detail)
			}

			// And through the compiler, with the target kernel set.
			pol := &seccomp.Policy{DefaultAction: a.act, Arches: []seccomp.Arch{nativeArch(t)}}
			if _, err := pol.CompileWith(seccomp.CompileOptions{Kernel: k}); (err != nil) != (rec.Expected == loadcheck.VerdictAbsent) {
				t.Errorf("CompileWith(Kernel: %v) for %s: err = %v, expected %s", k, a.name, err, rec.Expected)
			}
		})
	}
}

// seccompFlags are the flags of seccomp(2) and the releases that added them,
// from seccomp(2). The kernel refuses unknown flags with EINVAL. The probe
// of loadcheck.Probe tries each in a child, with the flag it needs.
var seccompFlags = []struct {
	name  string
	since bpf.KernelVersion
}{
	{"tsync", bpf.KernelVersion{Major: 3, Minor: 17}},
	{"log", bpf.KernelVersion{Major: 4, Minor: 14}},
	{"spec_allow", bpf.KernelVersion{Major: 4, Minor: 17}},
	{"new_listener", bpf.KernelVersion{Major: 5, Minor: 0}},
	{"tsync_esrch", bpf.KernelVersion{Major: 5, Minor: 7}},
	{"wait_killable_recv", bpf.KernelVersion{Major: 5, Minor: 19}},
}

func TestOracleSeccompFlags(t *testing.T) {
	needSeccomp(t)
	k := runningKernel()
	probed := seccompResults(t)
	for _, f := range seccompFlags {
		t.Run(f.name, func(t *testing.T) {
			pr := probed["seccompFlag:"+f.name]
			rec := loadcheck.Record{
				Suite: "seccomp-flag", Feature: "seccomp-flag:" + f.name,
				Since: f.since.String(), Expected: expectation(f.since, k),
				Loaded: pr.State == kernel.Present, Errno: int(pr.Errno), Detail: pr.Detail,
			}
			switch pr.State {
			case kernel.Present:
				rec.Verdict = loadcheck.VerdictPresent
			case kernel.Absent:
				rec.Verdict = loadcheck.VerdictAbsent
			default:
				rec.Verdict = loadcheck.VerdictInconclusive
			}
			if record(t, rec) {
				t.Errorf("flag %s: kernel %v: %v (%s), expected %s", f.name, k, pr.State, pr.Detail, rec.Expected)
			}
		})
	}
}

func TestSeccompKillFilterDoesNotKillTheCaller(t *testing.T) {
	needSeccomp(t)
	// A filter that kills on every system call must be survivable: the
	// child reports before it is filtered, and the caller is never touched.
	prog := []cbpf.RawInstruction{{Op: 0x06, K: uint32(seccomp.ActKillProcess)}}
	res, err := loadcheck.LoadSeccomp(prog, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Loaded {
		t.Fatalf("kill-everything filter rejected: %v", res.Errno)
	}
	bad, err := loadcheck.LoadSeccomp([]cbpf.RawInstruction{{Op: 0x06, K: 0}, {Op: 0x00}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if bad.Loaded || bad.Errno != syscall.EINVAL {
		t.Errorf("filter with a non-return last instruction: %+v", bad)
	}
}
