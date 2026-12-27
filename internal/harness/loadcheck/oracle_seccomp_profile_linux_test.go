//go:build linux && (amd64 || arm64 || riscv64)

package loadcheck_test

import (
	"maps"
	"slices"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf/cbpf"
	"github.com/tehmaze/bpf/internal/harness/loadcheck"
	"github.com/tehmaze/bpf/kernel"
	"github.com/tehmaze/bpf/seccomp"
	"github.com/tehmaze/bpf/seccomp/kernelset"
	"github.com/tehmaze/bpf/seccomp/policy"
)

// A filter compiled for a distribution profile has to give the verdicts that
// the distribution kernel gives, which is not what its release number says:
// calls of later releases are backported. These tests run in the kernel of a
// profile and compare both readings of it with what the kernel does.

// badArg is an argument that no call can act on: a descriptor of -1, an
// unmapped kernel address and a flags word with every bit set.
const badArg = ^uint64(0)

// failingArgs are the arguments of the backported calls, chosen so that each
// call fails before it does anything. A call without an entry fails the test
// rather than being made with arguments nobody looked at.
var failingArgs = map[string][6]uint64{
	// A bad descriptor.
	"cachestat": {badArg, 0, 0, 0},
	"fchmodat2": {badArg, 0, 0, badArg},

	// A bad descriptor and flags.
	"process_mrelease": {badArg, badArg},

	// No waiters, a bad clock and flags.
	"futex_waitv":   {0, 0, badArg, 0, badArg},
	"futex_wake":    {0, 0, 0, badArg},
	"futex_wait":    {0, 0, 0, badArg, 0, badArg},
	"futex_requeue": {0, badArg, 0, 0},

	// Bad flags.
	"set_mempolicy_home_node": {badArg, badArg, badArg, badArg},
	"map_shadow_stack":        {badArg, badArg, badArg},
}

// trampolineOnly are calls that the kernel makes for its own trampolines and
// that signal every other caller, whatever the arguments.
var trampolineOnly = map[string]bool{"uretprobe": true, "uprobe": true}

// guestProfiles returns the distribution profiles of the running kernel, and
// skips the test if there is none. Two profiles can be of one kernel package,
// such as a release and the hardware enablement kernel of the one before.
func guestProfiles(t *testing.T, arch seccomp.Arch) []*kernel.Set {
	t.Helper()

	_, release := loadcheck.RunningKernel()

	var out []*kernel.Set

	for _, info := range kernel.Profiles() {
		// The mainline profiles are of the kernels of the test matrix.
		// They have no backports to measure.
		if strings.HasPrefix(info.Name, "mainline-") {
			continue
		}

		set, err := kernel.Profile(info.Name)
		if err != nil {
			t.Fatal(err)
		}

		if set.Release() == release && set.Arch() == arch.String() {
			out = append(out, set)
		}
	}

	if len(out) == 0 {
		t.Skipf("no distribution profile of the kernel release %s", release)
	}

	return out
}

// backported returns the calls that set has although its release predates
// them, in the order of their numbers, leaving out those that cannot be made.
func backported(t *testing.T, set *kernel.Set, arch seccomp.Arch) []string {
	t.Helper()

	var out []string

	for name := range arch.Syscalls() {
		since, ok := arch.SyscallSince(name)
		if !ok || set.Kernel().AtLeast(since) || set.Syscall(arch.String(), name) != kernel.Present {
			continue
		}

		if loadcheck.NeverExecute(name) || trampolineOnly[name] {
			t.Logf("%s is backported and cannot be made", name)

			continue
		}

		out = append(out, name)
	}

	return out
}

func callNumber(t *testing.T, arch seccomp.Arch, name string) int32 {
	t.Helper()

	nr, ok := arch.Syscall(name)
	if !ok {
		t.Fatalf("no number of %s on %s", name, arch)
	}

	return nr
}

// TestOracleSeccompProfileBackports compiles one allow list for the profile
// of the running kernel and for the mainline kernel of the same release. The
// verdict of each reading must be what the kernel does under the filter it
// compiled: the profile's filter lets the backported calls through, the
// release's filter answers ENOSYS for them.
func TestOracleSeccompProfileBackports(t *testing.T) {
	needSeccomp(t)

	arch := nativeArch(t)

	for _, set := range guestProfiles(t, arch) {
		t.Run(set.Name(), func(t *testing.T) {
			testProfileBackports(t, set, arch)
		})
	}
}

// testProfileBackports is TestOracleSeccompProfileBackports for one profile.
func testProfileBackports(t *testing.T, set *kernel.Set, arch seccomp.Arch) {
	t.Helper()

	probes := backported(t, set, arch)

	t.Logf("profile %s (Linux %v, %s): backported calls %v", set.Name(), set.Kernel(), set.Release(), probes)

	if set.Name() == "rhel-9.4" && len(probes) == 0 {
		t.Fatal("rhel-9.4 has no backported calls")
	}

	args := map[string][6]uint64{
		// A call the policy does not name, below the calls of the stub.
		"getpid": {},
	}

	for _, name := range probes {
		a, ok := failingArgs[name]
		if !ok {
			t.Errorf("%s is backported: give it arguments that fail in failingArgs", name)

			continue
		}

		args[name] = a
	}

	p := &seccomp.Policy{
		DefaultAction: seccomp.ActErrno(uint16(syscall.EPERM)),
		Arches:        []seccomp.Arch{arch},
		Rules: []seccomp.Rule{
			{Syscall: "exit_group", Action: seccomp.ActAllow},
			{Syscall: "rt_sigreturn", Action: seccomp.ActAllow},
		},
	}

	names := slices.Sorted(maps.Keys(args))
	calls := make([]sysCall, len(names))

	for i, name := range names {
		calls[i] = sysCall{nr: uint64(callNumber(t, arch, name)), args: args[name]}

		if name != "getpid" {
			p.Rules = append(p.Rules, seccomp.Rule{Syscall: name, Action: seccomp.ActAllow})
		}
	}

	// What the kernel answers when no filter is in the way.
	allow := []cbpf.RawInstruction{{Op: 0x06, K: uint32(seccomp.ActAllow)}}
	open := errnosUnderFilters(t, [][]cbpf.RawInstruction{allow}, calls)

	for _, reading := range []struct {
		name     string
		opts     seccomp.CompileOptions
		backport seccomp.Action
	}{
		{
			name:     "profile",
			opts:     seccomp.CompileOptions{Features: kernelset.Features(set)},
			backport: seccomp.ActAllow,
		},
		{
			name:     "release",
			opts:     seccomp.CompileOptions{Kernel: set.Kernel()},
			backport: seccomp.ActErrno(uint16(syscall.ENOSYS)),
		},
	} {
		t.Run(reading.name, func(t *testing.T) {
			opts := reading.opts
			opts.UnknownSyscalls = seccomp.UnknownSyscallsErrno

			prog, err := p.CompileWith(opts)
			if err != nil {
				t.Fatal(err)
			}

			got := errnosUnderFilters(t, [][]cbpf.RawInstruction{prog}, calls)

			for i, name := range names {
				data := &seccomp.Data{NR: int32(calls[i].nr), Arch: arch.AuditArch(), Args: calls[i].args}

				verdict, err := p.EvaluateWith(arch, data, opts)
				if err != nil {
					t.Fatal(err)
				}

				t.Logf("%s: verdict %v, errno %d (%v), without a filter %d (%v)",
					name, verdict, int(got[i]), got[i], int(open[i]), open[i])

				want, wantErrno := reading.backport, open[i]

				if name == "getpid" {
					want = p.DefaultAction
				} else if open[i] == syscall.ENOSYS || open[i] == syscall.EPERM {
					t.Errorf("%s without a filter: %v, which does not tell it from a verdict of the filter", name, open[i])
				}

				switch want {
				case seccomp.ActErrno(uint16(syscall.ENOSYS)):
					wantErrno = syscall.ENOSYS
				case seccomp.ActErrno(uint16(syscall.EPERM)):
					wantErrno = syscall.EPERM
				}

				if verdict != want {
					t.Errorf("%s: verdict %v, want %v", name, verdict, want)
				}

				if got[i] != wantErrno {
					t.Errorf("%s: errno %v, want %v", name, got[i], wantErrno)
				}
			}
		})
	}
}

// TestOracleSeccompProfileBaseline compiles the baseline of the policy
// language for the profile of the running kernel: the kernel loads it, a call
// it denies gets its errno and a call it allows reaches the kernel.
func TestOracleSeccompProfileBaseline(t *testing.T) {
	needSeccomp(t)

	arch := nativeArch(t)

	for _, set := range guestProfiles(t, arch) {
		t.Run(set.Name(), func(t *testing.T) {
			testProfileBaseline(t, set, arch)
		})
	}
}

// testProfileBaseline is TestOracleSeccompProfileBaseline for one profile.
func testProfileBaseline(t *testing.T, set *kernel.Set, arch seccomp.Arch) {
	t.Helper()

	f, err := policy.Builtin("internet-facing-daemon")
	if err != nil {
		t.Fatal(err)
	}

	c, err := f.Documents[0].Compile(policy.Target{Profile: set.Name(), Architectures: []string{arch.String()}})
	if err != nil {
		t.Fatal(err)
	}

	if c.Profile == nil || c.Profile.Name() != set.Name() {
		t.Fatalf("compiled for the profile %s, want %s", c.Profile.Name(), set.Name())
	}

	prog, err := c.BPF()
	if err != nil {
		t.Fatal(err)
	}

	// setns of no descriptor is denied by the baseline, close of none is not.
	calls := []sysCall{
		{nr: unix.SYS_SETNS, args: [6]uint64{badArg, badArg}},
		{nr: unix.SYS_CLOSE, args: [6]uint64{badArg}},
	}
	got := errnosUnderFilters(t, [][]cbpf.RawInstruction{prog}, calls)

	for i, want := range []struct {
		name    string
		verdict seccomp.Action
		errno   syscall.Errno
	}{
		{"setns", seccomp.ActErrno(uint16(syscall.EPERM)), syscall.EPERM},
		{"close", seccomp.ActAllow, syscall.EBADF},
	} {
		data := &seccomp.Data{NR: int32(calls[i].nr), Arch: arch.AuditArch(), Args: calls[i].args}

		verdict, err := c.Policy.EvaluateWith(arch, data, c.Options)
		if err != nil {
			t.Fatal(err)
		}

		t.Logf("%s under the baseline for %s: verdict %v, errno %d (%v)", want.name, set.Name(), verdict, int(got[i]), got[i])

		if verdict != want.verdict {
			t.Errorf("%s: verdict %v, want %v", want.name, verdict, want.verdict)
		}

		if got[i] != want.errno {
			t.Errorf("%s: errno %v, want %v", want.name, got[i], want.errno)
		}
	}
}
