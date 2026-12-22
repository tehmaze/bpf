package lint

import (
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/kernel/symbols"
)

// recordedProfiles are kernel profiles the symbols package ships, which stand
// in for a running kernel when a policy is linted offline. syscall is the
// arch-specific entry wrapper a write(2) kprobe resolves through, and modules
// the number of modules that were loaded when the kernel was recorded.
var recordedProfiles = []struct {
	name    string
	arch    string
	release string
	syscall string
	modules int
}{
	{"oracle-9-uek8", "x86_64", "6.12.0-204.92.4.2.el9uek.x86_64", "__x64_sys_write", 60},
	{"oracle-9-uek8-arm64", "arm64", "6.12.0-204.92.4.2.el9uek.aarch64", "__arm64_sys_write", 47},
	{"oracle-10-uek8", "x86_64", "6.12.0-202.76.4.4.el10uek.x86_64", "__x64_sys_write", 66},
	{"centos-stream-9", "x86_64", "5.14.0-775.el9.x86_64", "__x64_sys_write", 0},
}

func TestRecordedProfilesLoad(t *testing.T) {
	for _, rp := range recordedProfiles {
		t.Run(rp.name, func(t *testing.T) {
			p, err := symbols.Load(rp.name)
			if err != nil {
				t.Fatalf("Load(%q): %v", rp.name, err)
			}

			if p.Arch != rp.arch {
				t.Errorf("Arch = %q, want %q", p.Arch, rp.arch)
			}

			if p.Release != rp.release {
				t.Errorf("Release = %q, want %q", p.Release, rp.release)
			}

			// xfs is a module on all of these kernels, and is loaded where any are.
			xfs := rp.modules > 0
			if len(p.Modules) != rp.modules || slices.Contains(p.Modules, "xfs") != xfs || p.HasFunction("xfs_file_open") != xfs {
				t.Errorf("%d modules, want %d; xfs and its functions listed: want %v: %v", len(p.Modules), rp.modules, xfs, p.Modules)
			}

			if !p.HasFunction("security_file_open") {
				t.Error("security_file_open is not a function of the profile")
			}

			if !p.HasFunction(rp.syscall) {
				t.Errorf("%q is not a function of the profile", rp.syscall)
			}

			if !p.HasTracepoint("sched", "sched_process_exec") {
				t.Error("sched:sched_process_exec is not a tracepoint of the profile")
			}
		})
	}
}

// TestLintRecordedProfiles lints clean policies against the recorded profiles,
// so a kprobe, a tracepoint and a syscall kprobe all resolve against a real
// kernel's symbols. The syscall kprobe resolves through the arch-specific
// wrapper, which on the arm64 profile is __arm64_sys_write. The features are of
// an x86_64 kernel, which the lint points out for the arm64 profile.
func TestLintRecordedProfiles(t *testing.T) {
	feat := mainline(t, "mainline-6.12")

	for _, rp := range recordedProfiles {
		t.Run(rp.name, func(t *testing.T) {
			p, err := symbols.Load(rp.name)
			if err != nil {
				t.Fatalf("Load(%q): %v", rp.name, err)
			}

			for _, name := range []string{"ok", "syscall-wrapper"} {
				t.Run(name, func(t *testing.T) {
					got := Lint(policy(t, name), p, feat, LintOptions{})
					if rp.arch == "arm64" {
						if len(got) == 0 || !got[0].Unknown || !strings.Contains(got[0].Message, "kernel for x86_64") {
							t.Fatalf("no word on features of another architecture: %v", got)
						}

						got = got[1:]
					}

					if len(got) == 0 {
						return
					}

					lines := make([]string, len(got))
					for i, f := range got {
						lines[i] = f.Severity.String() + ": " + f.Message
					}

					t.Errorf("Lint(%q) against %s: %d findings, want none:\n%s", name, rp.name, len(got), strings.Join(lines, "\n"))
				})
			}
		})
	}
}
