//go:build linux

package tetragondiff

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/internal/harness/loadcheck"
	"github.com/tehmaze/bpf/internal/tetragonobj"
)

// TestMain lets the test binary act as the workload helper that the
// differential runs for each step.
func TestMain(m *testing.M) {
	if status, ok := RunChild(); ok {
		os.Exit(status)
	}
	os.Exit(m.Run())
}

// diffCases are the corpus cases the kernel differential runs.
var diffCases = []string{"openat_write", "matchargs-string", "lsm-observe", "uprobe-observe", "sock-addr-port", "return-matchreturnargs"}

// TestKernelDiff loads the generic kprobe objects of Tetragon in the pure-Go
// machine and in the running kernel, makes the call of each step of a corpus
// case in both, and compares what the programs did. Each hook has a program
// set of its own, as the agent loads them with kprobe multi disabled.
func TestKernelDiff(t *testing.T) {
	dir, target, kv := kernelEnv(t)
	for _, name := range diffCases {
		t.Run(name, func(t *testing.T) {
			plan, err := LoadPlan(CorpusDir(), name)
			if err != nil {
				t.Fatal(err)
			}
			set := &rigs{plan: plan}
			defer set.close()
			for i := range plan.Hooks {
				r, err := newRig(dir, plan, i, target, kv)
				var skip *SkipError
				if errors.As(err, &skip) {
					t.Skipf("hook %d: %v", i, err)
				}
				if err != nil {
					t.Fatalf("hook %d: %v", i, err)
				}
				set.rigs = append(set.rigs, r)
			}
			runSteps(t, plan, set)
		})
	}
}

// kernelEnv checks that the differential may run here and returns what it
// loads: the directory of the objects, the BTF of the running kernel and its
// release.
func kernelEnv(t *testing.T) (string, *btf.Spec, bpf.KernelVersion) {
	t.Helper()
	if os.Getenv(EnvOptIn) != "1" {
		t.Skipf("set %s=1 to run the kernel differential", EnvOptIn)
	}
	if os.Getenv("LOADCHECK_DISPOSABLE_KERNEL") != "1" {
		t.Skip("loads programs and fills maps: run it in a disposable kernel (LOADCHECK_DISPOSABLE_KERNEL=1)")
	}
	if err := loadcheck.AvailableEBPF(); err != nil {
		t.Skipf("eBPF is not available here: %v", err)
	}
	dir := os.Getenv(EnvDir)
	if dir == "" {
		dir = tetragonobj.Dir(t)
	}
	target, err := btf.LoadFile(btf.KernelPath)
	if err != nil {
		t.Skipf("%v: %v", errNoVmlinuxBTF, err)
	}
	kv, release := loadcheck.RunningKernel()
	t.Logf("kernel %s, objects from %s", release, dir)
	for _, l := range DescribeKernel(target, KernelConfig()) {
		t.Log(l)
	}
	// The disposable kernel may have no /etc/passwd, which openat_write opens.
	if _, err := os.Stat("/etc/passwd"); err != nil {
		_ = os.MkdirAll("/etc", 0o755)
		if err := os.WriteFile("/etc/passwd", []byte("root:x:0:0::/:/bin/sh\n"), 0o644); err != nil {
			t.Logf("no /etc/passwd, and it cannot be made: %v", err)
		}
	}

	// The steps open files in /tmp and connect over the loopback interface,
	// which a disposable kernel may not have set up.
	_ = os.MkdirAll("/tmp", 0o1777)
	if err := loopbackUp(); err != nil {
		t.Logf("the loopback interface: %v", err)
	}
	return dir, target, kv
}

// runSteps makes each step of the plan in the rigs and compares the sides.
func runSteps(t *testing.T, plan *Plan, set *rigs) {
	t.Helper()
	for _, n := range set.notes() {
		t.Log(n)
	}
	for _, st := range plan.Steps {
		t.Run(st.Name, func(t *testing.T) {
			if why, ok := plan.Skipped[st.Name]; ok {
				t.Skip(why)
			}
			reports, err := set.runStep(st)
			var skip *SkipError
			if errors.As(err, &skip) {
				t.Skip(skip.Reason)
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(reports) == 0 {
				t.Skip(errNothing)
			}
			for _, rep := range reports {
				t.Logf("hook %d: kernel %s; machine %s", rep.Hook, describe(rep.Kernel), describe(rep.Machine))
				if rep.Sets != nil {
					t.Logf("hook %d: entry after the call: kernel %+v, machine %+v", rep.Hook, rep.Sets.Kernel, rep.Sets.Machine)
					if rep.Sets.Kernel != rep.Sets.Machine {
						t.Errorf("hook %d: the entry of the kernel has %+v after the call, the machine's %+v", rep.Hook, rep.Sets.Kernel, rep.Sets.Machine)
					}
					if want := ownEntries[st.Name]; rep.Sets.Machine != want {
						t.Errorf("hook %d: the entry has %+v after the call, the model says %+v", rep.Hook, rep.Sets.Machine, want)
					}
				}
				if len(rep.Diffs) > 0 {
					t.Errorf("hook %d (%s) differs:\n%s", rep.Hook, plan.Hooks[rep.Hook].Message, strings.Join(rep.Diffs, "\n"))
				}
				// The recorded run of the agent is a check of the machine
				// alone: the kernel is compared with the machine above. With
				// one program set for all hooks it says which hooks posted.
				if st.Own {
					if want := slices.Contains(ownPosts[plan.Name][st.Name], rep.Hook); want != rep.Machine.Posted {
						t.Errorf("hook %d: the machine posted %v, the policy says %v", rep.Hook, rep.Machine.Posted, want)
					}
				} else if exp, ok := policyPosts[plan.Name]; ok {
					if want := slices.Contains(exp[st.Name], rep.Hook); want != rep.Machine.Posted {
						t.Errorf("hook %d: the machine posted %v, the policy says %v", rep.Hook, rep.Machine.Posted, want)
					}
				} else if plan.RecordedKnown {
					want := slices.Contains(plan.RecordedHooks[st.Name], rep.Hook)
					if set.base == nil && len(plan.Hooks) == 1 {
						want = plan.Recorded[st.Name]
					}
					if set.base != nil || len(plan.Hooks) == 1 {
						if want != rep.Machine.Posted {
							t.Errorf("hook %d: the machine posted %v, the recorded agent run posted %v", rep.Hook, rep.Machine.Posted, want)
						}
					}
				}
			}
		})
	}
}

// describe is a short line for a log.
func describe(o Observation) string {
	var s []string
	if o.Posted {
		s = append(s, fmt.Sprintf("posted action %d, %d bytes of arguments", o.Action, len(o.Args)))
	} else {
		s = append(s, "silent")
	}
	if o.ReturnPosted {
		s = append(s, fmt.Sprintf("return action %d", o.ReturnAction))
	}
	if o.Killed {
		s = append(s, "killed")
	}
	s = append(s, fmt.Sprintf("%d events, returned %d", o.Events, int64(o.Returned))) //nolint:gosec // register image.
	return strings.Join(s, ", ")
}

// loopbackUp brings the loopback interface up, which the connects of the
// sock cases need to reach tcp_connect.
func loopbackUp() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	ifr, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		return err
	}
	if ifr.Uint16()&unix.IFF_UP != 0 {
		return nil
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	return unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr)
}

// TestKernelDiffMulti is [TestKernelDiff] with one program set of the
// kprobe-multi objects for all hooks of a case, linked once with the index of
// each hook as its cookie.
func TestKernelDiffMulti(t *testing.T) {
	dir, target, kv := kernelEnv(t)
	for _, name := range slices.Concat(MultiCases, OwnMultiCases) {
		t.Run(name, func(t *testing.T) {
			plan, err := LoadPlan(CorpusDir(), name)
			if err != nil {
				t.Fatal(err)
			}
			set, err := newMultiRigs(dir, plan, target, kv)
			var skip *SkipError
			if errors.As(err, &skip) {
				t.Skip(err)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer set.close()
			runSteps(t, plan, set)
		})
	}
}
