package policy

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/seccomp"
)

// The verdict tests of the ssh-shell baselines. The expected verdicts are
// written here from the documented design, not read from the builtin files:
// production kills four kinds of calls and denies a list with EPERM; staging
// and development drop calls from it and nothing else.

// sshKilled are the selectors that ssh-shell-production kills on.
var sshKilled = []string{"@module", "kexec_load", "kexec_file_load", "@raw-io", "@cpu-emulation"}

// sshDenied are the selectors that ssh-shell-production denies with EPERM,
// before the kills, which win where the two overlap.
var sshDenied = []string{
	"@mount", "@swap", "reboot", "@clock-set", "@admin-host", "acct", "syslog",
	"@debug", "@bpf", "@io-uring", "@userfaultfd", "open_by_handle_at",
	"fanotify_init", "migrate_pages", "move_pages", "setns", "@obsolete",
}

// sshProcessInspect is the @process-inspect group of the staging and
// development baselines.
var sshProcessInspect = []string{"ptrace", "process_vm_readv", "process_vm_writev", "kcmp", "pidfd_getfd"}

// sshTiers are the baselines and the calls each drops from production.
var sshTiers = []struct {
	name  string
	drops []string
}{
	{"ssh-shell-production", nil},
	{"ssh-shell-staging", append(slices.Clone(sshProcessInspect), "perf_event_open")},
	{"ssh-shell-development", append(slices.Clone(sshProcessInspect), "perf_event_open", "bpf")},
}

// expandAll expands selectors into call names.
func expandAll(t *testing.T, sels []string) map[string]bool {
	t.Helper()

	out := map[string]bool{}

	for _, s := range sels {
		if !strings.HasPrefix(s, "@") {
			out[s] = true

			continue
		}

		names, err := Expand(strings.TrimPrefix(s, "@"))
		if err != nil {
			t.Fatal(err)
		}

		for _, n := range names {
			out[n] = true
		}
	}

	return out
}

// sshWant returns the verdict a tier gives a call with all arguments zero.
func sshWant(killed, denied map[string]bool, drops []string, a seccomp.Arch, name string) seccomp.Action {
	switch {
	case killed[name]:
		return seccomp.ActKillProcess
	case slices.Contains(drops, name):
		return seccomp.ActAllow
	case denied[name]:
		return seccomp.ActErrno(1)
	case name == "clone3":
		return seccomp.ActErrno(38)
	case name == "socket" && a != seccomp.ArchI386:
		// Family 0, AF_UNSPEC, is none of the four allowed.
		return seccomp.ActErrno(97)
	}

	return seccomp.ActAllow
}

// TestSSHShellVerdicts runs the compiled filter of each ssh-shell baseline
// on every call number of every architecture, with all arguments zero, and
// compares it with the documented design: the kills, the EPERM list, the
// drops of each tier and the argument rules at zero. It logs the number of
// calls each tier denies and kills per architecture.
func TestSSHShellVerdicts(t *testing.T) {
	killed := expandAll(t, sshKilled)
	denied := expandAll(t, sshDenied)

	for _, tier := range sshTiers {
		t.Run(tier.name, func(t *testing.T) {
			c := compileCase(t, "", tier.name, Target{})
			if len(c.Arches) != len(seccomp.Arches()) {
				t.Fatalf("%d architectures compiled, want %d", len(c.Arches), len(seccomp.Arches()))
			}

			run := compiledRunner(t, c)

			for _, a := range c.Arches {
				names := namesByNumber(a)
				kills, denies := 0, 0

				for _, nr := range verdictNumbers(a) {
					want := seccomp.ActAllow
					for _, n := range names[nr] {
						if w := sshWant(killed, denied, tier.drops, a, n); seccomp.MoreRestrictive(w, want) < 0 {
							want = w
						}
					}

					got := run(&seccomp.Data{NR: nr, Arch: a.AuditArch()})
					if got != want {
						t.Errorf("%s %d %v: %v, want %v", a, nr, names[nr], got, want)
					}

					if len(names[nr]) > 0 {
						switch {
						case got == seccomp.ActKillProcess:
							kills++
						case got != seccomp.ActAllow:
							denies++
						}
					}
				}

				t.Logf("%s: %d calls killed, %d denied with an errno at zero arguments", a, kills, denies)
			}
		})
	}
}

// TestSSHShellDrops checks that staging and development differ from
// production on exactly the calls they drop, on every architecture and with
// the separate layers as well as the stacked filter, and that they drop
// nothing that production kills.
func TestSSHShellDrops(t *testing.T) {
	prod := compileCase(t, "", "ssh-shell-production", Target{})

	for _, tier := range sshTiers[1:] {
		t.Run(tier.name, func(t *testing.T) {
			c := compileCase(t, "", tier.name, Target{})

			if len(c.Layers) != 1 || c.Layers[0].Name != "builtin:ssh-shell-production" {
				t.Fatalf("layers %+v, want builtin:ssh-shell-production", c.Layers)
			}

			if got := c.Layers[0].Dropped; !slices.Equal(got, slices.Sorted(slices.Values(tier.drops))) {
				t.Errorf("dropped %v, want %v", got, tier.drops)
			}

			for _, a := range c.Arches {
				for name, nr := range a.Syscalls() {
					d := &seccomp.Data{NR: nr, Arch: a.AuditArch()}
					p, got := prod.Policy.Evaluate(a, d), c.Policy.Evaluate(a, d)

					var parts []seccomp.Action
					for _, part := range c.parts {
						parts = append(parts, part.Evaluate(a, d))
					}

					if sep := seccomp.CombineVerdicts(parts...); sep != got {
						t.Errorf("%s %s: stacked %v, separate layers %v", a, name, got, sep)
					}

					dropped := slices.Contains(tier.drops, name)
					switch {
					case dropped && got != seccomp.ActAllow:
						t.Errorf("%s %s: dropped but %v", a, name, got)
					case dropped && p == seccomp.ActAllow:
						t.Errorf("%s %s: dropped, but production allows it already", a, name)
					case !dropped && got != p:
						t.Errorf("%s %s: %v, production %v", a, name, got, p)
					}
				}
			}
		})
	}
}

// TestSSHShellArgs runs the argument rules of each ssh-shell baseline on
// both sides of each condition. They are those of internet-facing-daemon.
func TestSSHShellArgs(t *testing.T) {
	for _, tier := range sshTiers {
		t.Run(tier.name, func(t *testing.T) {
			checkDaemonArgs(t, compileCase(t, "", tier.name, Target{}))
		})
	}
}

// TestSSHShellVersusDaemon lists the differences between ssh-shell-production
// and internet-facing-daemon on x86_64, so that a change to either baseline
// that widens or narrows the gap shows here.
func TestSSHShellVersusDaemon(t *testing.T) {
	arch := []string{"x86_64"}
	prod := compileCase(t, "", "ssh-shell-production", Target{Architectures: arch})
	daemon := compileCase(t, "", "internet-facing-daemon", Target{Architectures: arch})

	eperm, kill := seccomp.ActErrno(1), seccomp.ActKillProcess
	want := map[string][2]seccomp.Action{}

	for _, n := range []string{"add_key", "keyctl", "request_key", "quotactl", "quotactl_fd"} {
		want[n] = [2]seccomp.Action{seccomp.ActAllow, eperm}
	}

	for _, n := range []string{"migrate_pages", "move_pages"} {
		want[n] = [2]seccomp.Action{eperm, seccomp.ActAllow}
	}

	for n := range expandAll(t, sshKilled) {
		if _, ok := seccomp.ArchX86_64.Syscall(n); ok {
			want[n] = [2]seccomp.Action{kill, eperm}
		}
	}

	got := map[string][2]seccomp.Action{}

	for name, nr := range seccomp.ArchX86_64.Syscalls() {
		d := &seccomp.Data{NR: nr, Arch: seccomp.ArchX86_64.AuditArch()}
		if p, q := prod.Policy.Evaluate(seccomp.ArchX86_64, d), daemon.Policy.Evaluate(seccomp.ArchX86_64, d); p != q {
			got[name] = [2]seccomp.Action{p, q}
		}
	}

	if !maps.Equal(got, want) {
		for _, n := range slices.Sorted(maps.Keys(got)) {
			if want[n] != got[n] {
				t.Errorf("%s: production %v, daemon %v; want %v", n, got[n][0], got[n][1], want[n])
			}
		}

		for _, n := range slices.Sorted(maps.Keys(want)) {
			if _, ok := got[n]; !ok {
				t.Errorf("%s: no difference, want production %v, daemon %v", n, want[n][0], want[n][1])
			}
		}
	}
}
