package kernelset_test

import (
	"encoding/binary"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/kernel"
	"github.com/tehmaze/bpf/seccomp"
	"github.com/tehmaze/bpf/seccomp/kernelset"
)

func profile(t *testing.T, name string) *kernel.Set {
	t.Helper()

	s, err := kernel.Profile(name)
	if err != nil {
		t.Fatal(err)
	}

	return s
}

// RHEL 9.4 runs 5.14 and has calls of later releases backported.
func TestBackportedCalls(t *testing.T) {
	enosys := seccomp.ActErrno(38)
	rhel := seccomp.CompileOptions{Features: kernelset.Features(profile(t, "rhel-9.4"))}
	mainline := seccomp.CompileOptions{Kernel: bpf.KernelVersion{Major: 5, Minor: 14}}

	for _, call := range []string{"cachestat", "futex_waitv", "process_mrelease", "set_mempolicy_home_node"} {
		t.Run(call, func(t *testing.T) {
			p := &seccomp.Policy{
				DefaultAction: seccomp.ActErrno(1),
				Arches:        []seccomp.Arch{seccomp.ArchX86_64},
				Rules: []seccomp.Rule{
					{Syscall: "write", Action: seccomp.ActAllow},
					{Syscall: call, Action: seccomp.ActAllow},
				},
			}
			nr, ok := seccomp.ArchX86_64.Syscall(call)
			if !ok {
				t.Fatalf("no number for %s", call)
			}

			if got := run(t, p, rhel, nr); got != seccomp.ActAllow {
				t.Errorf("rhel-9.4: %v, want allow", got)
			}

			since, _ := seccomp.ArchX86_64.SyscallSince(call)
			if mainline.Kernel.AtLeast(since) {
				return // 5.14 has it, so there is nothing to compare
			}

			if got := run(t, p, mainline, nr); got != enosys {
				t.Errorf("mainline 5.14: %v, want ENOSYS", got)
			}
		})
	}
}

// run compiles p with opts and the unknown-syscall stub, and returns what the
// filter does with the x86_64 call nr.
func run(t *testing.T, p *seccomp.Policy, opts seccomp.CompileOptions, nr int32) seccomp.Action {
	t.Helper()

	opts.ByteOrder = binary.LittleEndian
	opts.UnknownSyscalls = seccomp.UnknownSyscallsErrno

	prog, err := p.CompileWith(opts)
	if err != nil {
		t.Fatal(err)
	}

	f, err := seccomp.NewFilter(prog, binary.LittleEndian)
	if err != nil {
		t.Fatal(err)
	}

	v, err := f.Run(&seccomp.Data{NR: nr, Arch: seccomp.ArchX86_64.AuditArch()})
	if err != nil {
		t.Fatal(err)
	}

	return seccomp.Action(v)
}

func TestProfilesHaveEveryAction(t *testing.T) {
	actions := []seccomp.Action{
		seccomp.ActKillProcess, seccomp.ActKillThread, seccomp.ActTrap, seccomp.ActErrnoBase,
		seccomp.ActNotify, seccomp.ActTraceBase, seccomp.ActLog, seccomp.ActAllow,
	}

	for _, info := range kernel.Profiles() {
		f := kernelset.Features(profile(t, info.Name))
		if f.Name() != info.Name {
			t.Errorf("Name() = %q, want %q", f.Name(), info.Name)
		}

		for _, a := range actions {
			// 4.19 is older than user notification.
			want := seccomp.FeaturePresent
			if info.Name == "mainline-4.19" && a == seccomp.ActNotify {
				want = seccomp.FeatureAbsent
			}

			if got := f.Action(a); got != want {
				t.Errorf("%s: action %v is %d, want %d", info.Name, a, got, want)
			}
		}
	}
}

func TestNilSet(t *testing.T) {
	if f := kernelset.Features(nil); f != nil {
		t.Errorf("Features(nil) = %v, want nil", f)
	}
}

// The x86_64 profile of RHEL 9.4 answers for i386 and x32 as well.
func TestCompatArches(t *testing.T) {
	f := kernelset.Features(profile(t, "rhel-9.4"))

	for _, tc := range []struct {
		arch seccomp.Arch
		call string
		want seccomp.FeatureState
	}{
		{seccomp.ArchI386, "cachestat", seccomp.FeaturePresent},
		{seccomp.ArchI386, "statmount", seccomp.FeatureAbsent},
		{seccomp.ArchX32, "listmount", seccomp.FeatureAbsent},
		// x86_64 lacks it, i386 has always had it.
		{seccomp.ArchI386, "set_thread_area", seccomp.FeatureUnknown},
		{seccomp.ArchAARCH64, "cachestat", seccomp.FeatureUnknown},
		{seccomp.ArchARM, "cachestat", seccomp.FeatureUnknown},
	} {
		if got := f.Syscall(tc.arch, tc.call); got != tc.want {
			t.Errorf("%v %s: %d, want %d", tc.arch, tc.call, got, tc.want)
		}
	}

	arm := kernelset.Features(profile(t, "mainline-6.12-arm64"))
	if got := arm.Syscall(seccomp.ArchARM, "statmount"); got != seccomp.FeaturePresent {
		t.Errorf("arm statmount on arm64: %d, want present", got)
	}
}
