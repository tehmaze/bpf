package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/internal/testenv"
	"github.com/tehmaze/bpf/seccomp"
)

// argVariants are the baseline drop-ins with the argument rules, which the
// oracle of the real systemd has not seen: the filters of the directives are
// modelled (systemd_directives.go) and the models checked against the rules.
var argVariants = []struct {
	unit   string
	groups bool
}{
	{"baseline-args", false},
	{"baseline-args-groups", true},
}

func baselineArgsDropIn(t testing.TB, rel int, arches []string, groups bool) (*Compiled, []byte, Diagnostics, error) {
	t.Helper()

	c, err := baselineFullDoc(t).Compile(Target{Architectures: arches, Systemd: strconv_itoa(rel)})
	if err != nil {
		t.Fatal(err)
	}

	out, infos, err := c.Systemd(SystemdOptions{Groups: groups})

	return c, out, infos, err
}

func strconv_itoa(n int) string { return fmt.Sprint(n) }

// TestSystemdBaselineArgs checks the drop-in of the baseline with its argument
// rules for every release: from 252 on the rules are three directives, before
// that the namespaces rule has no directive that says the same (systemd 245
// and 249 know no time namespace, and 249 and older no clone3 rule), and the
// drop-in fails the way any policy that systemd cannot express does.
func TestSystemdBaselineArgs(t *testing.T) {
	testenv.SkipUnderRace(t)
	for _, row := range sdRows(t) {
		for _, m := range sdMachines {
			for _, v := range argVariants {
				name := fmt.Sprintf("%s/%s.%s", row.dir, v.unit, m.name)

				t.Run(name, func(t *testing.T) {
					_, got, infos, err := baselineArgsDropIn(t, row.release, m.arches, v.groups)

					if row.release < 252 {
						if err == nil {
							t.Fatal("a drop-in for systemd before 252 cannot say the namespaces rule")
						}

						diags := DiagnosticsOf(err)
						if !strings.Contains(diags.String(), "SP1040") || !strings.Contains(diags.String(), "rule new-namespaces") {
							t.Errorf("want SP1040 for the namespaces rule, got %v", err)
						}

						return
					}

					if err != nil {
						t.Fatal(err)
					}

					golden := filepath.Join("testdata", "systemd", name+".conf")

					if *update {
						if err := os.WriteFile(golden, got, 0o644); err != nil {
							t.Fatal(err)
						}
					}

					want, err := os.ReadFile(golden)
					if err != nil {
						t.Fatal(err)
					}

					if string(got) != string(want) {
						t.Errorf("drop-in differs from %s (run go test -update)\n--- got\n%s--- want\n%s", golden, got, want)
					}

					for _, line := range []string{"RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK", "RestrictNamespaces=yes", "LockPersonality=yes"} {
						if !strings.Contains(string(got), line+"\n") {
							t.Errorf("drop-in lacks %q", line)
						}
					}

					if n := strings.Count(infos.String(), "SP2023"); n != 3 {
						t.Errorf("%d directive infos, want 3:\n%s", n, infos)
					}
				})
			}
		}
	}
}

// TestSystemdDirectives is the table of what becomes a directive, and what
// stays unrepresentable for want of being exactly the filter of one.
func TestSystemdDirectives(t *testing.T) {
	rule := func(call, matchArgs, action string) string {
		return fmt.Sprintf(`
    - syscalls: [%s]
      matchArgs:
%s      action: Errno
      argError: %s
`, call, matchArgs, action)
	}

	cases := []struct {
		name  string
		rules string
		arch  []string
		want  []string // lines of the drop-in
		fail  string   // otherwise: the error
		rel   string   // systemd release; 257 when empty
	}{
		{
			name:  "address families allow list",
			rules: rule("socket", entry(0, "NotEqual", "[AF_UNIX, AF_INET, AF_INET6]", "width: 64"), "EAFNOSUPPORT"),
			arch:  []string{"x86_64"},
			want:  []string{"RestrictAddressFamilies=", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6"},
		},
		{
			name:  "address families deny list",
			rules: rule("socket", entry(0, "Equal", "[AF_PACKET, AF_ALG]", "width: 64"), "EAFNOSUPPORT"),
			arch:  []string{"aarch64"},
			want:  []string{"RestrictAddressFamilies=~AF_PACKET AF_ALG"},
		},
		{
			name:  "address families allow list at the default width: the filter of systemd is the 64-bit one",
			rules: rule("socket", entry(0, "NotEqual", "[AF_UNIX, AF_INET]"), "EAFNOSUPPORT"),
			arch:  []string{"x86_64"},
			fail:  "socket",
		},
		{
			name:  "address families with another errno",
			rules: rule("socket", entry(0, "NotEqual", "[AF_UNIX]", "width: 64"), "EPERM"),
			arch:  []string{"x86_64"},
			fail:  "socket",
		},
		{
			name:  "address families and a type: more than the directive",
			rules: rule("socket", entry(0, "NotEqual", "[AF_UNIX]", "width: 64")+entry(1, "Equal", "[SOCK_RAW]", "width: 64"), "EAFNOSUPPORT"),
			arch:  []string{"x86_64"},
			fail:  "socket",
		},
		{
			name: "namespaces, some",
			rules: rule("unshare", entry(0, "Mask", "[CLONE_NEWUSER, CLONE_NEWNET]"), "EPERM") +
				rule("clone", entry(0, "Mask", "[CLONE_NEWUSER, CLONE_NEWNET]"), "EPERM") +
				rule("setns", entry(1, "Equal", "[0]", "width: 64"), "EPERM") +
				rule("setns", entry(1, "Mask", "[CLONE_NEWUSER, CLONE_NEWNET]", "width: 64"), "EPERM") +
				rule("clone3", "        - index: 0\n          operator: GreaterEqual\n          values: [0]\n          width: 64\n", "ENOSYS"),
			arch: []string{"x86_64"},
			want: []string{"RestrictNamespaces=~net user"},
			rel:  "258",
		},
		{
			// 252 to 257 block the time namespace too in the ~ form.
			name: "namespaces, some, before 258",
			rules: rule("unshare", entry(0, "Mask", "[CLONE_NEWUSER, CLONE_NEWNET]"), "EPERM") +
				rule("clone", entry(0, "Mask", "[CLONE_NEWUSER, CLONE_NEWNET]"), "EPERM") +
				rule("setns", entry(1, "Equal", "[0]", "width: 64"), "EPERM") +
				rule("setns", entry(1, "Mask", "[CLONE_NEWUSER, CLONE_NEWNET]", "width: 64"), "EPERM") +
				rule("clone3", "        - index: 0\n          operator: GreaterEqual\n          values: [0]\n          width: 64\n", "ENOSYS"),
			arch: []string{"x86_64"},
			want: []string{"RestrictNamespaces=", "RestrictNamespaces=cgroup ipc mnt pid uts time"},
		},
		{
			name:  "namespaces, a flag that clone does not filter",
			rules: rule("unshare", entry(0, "Mask", "[CLONE_NEWUSER]"), "EPERM"),
			arch:  []string{"x86_64"},
			fail:  "unshare",
		},
		{
			name:  "personality",
			rules: rule("personality", entry(0, "NotEqual", "[PER_LINUX]", "width: 64"), "EPERM"),
			arch:  []string{"x86_64", "aarch64"},
			want:  []string{"LockPersonality=yes"},
		},
		{
			name:  "personality for another persona",
			rules: rule("personality", entry(0, "NotEqual", "[PER_LINUX32]", "width: 64"), "EPERM"),
			arch:  []string{"x86_64"},
			fail:  "personality",
		},
		{
			name:  "personality at the default width is the 32-bit compare, not systemd's",
			rules: rule("personality", entry(0, "NotEqual", "[PER_LINUX]"), "EPERM"),
			arch:  []string{"x86_64"},
			fail:  "personality",
		},
		{
			name: "memory deny write execute",
			rules: rule("mmap", entry(2, "AllBitsSet", "[PROT_WRITE, PROT_EXEC]"), "EPERM") +
				rule("mprotect", entry(2, "Mask", "[PROT_EXEC]"), "EPERM") +
				rule("pkey_mprotect", entry(2, "Mask", "[PROT_EXEC]"), "EPERM") +
				rule("shmat", entry(2, "Mask", "[SHM_EXEC]"), "EPERM"),
			arch: []string{"x86_64"},
			want: []string{"MemoryDenyWriteExecute=yes"},
			rel:  "252",
		},
		{
			name: "memory deny write execute from 254: prctl(PR_SET_MDWE), not a filter",
			rules: rule("mmap", entry(2, "AllBitsSet", "[PROT_WRITE, PROT_EXEC]"), "EPERM") +
				rule("mprotect", entry(2, "Mask", "[PROT_EXEC]"), "EPERM") +
				rule("pkey_mprotect", entry(2, "Mask", "[PROT_EXEC]"), "EPERM") +
				rule("shmat", entry(2, "Mask", "[SHM_EXEC]"), "EPERM"),
			arch: []string{"x86_64"},
			fail: "mmap",
			rel:  "254",
		},
		{
			name: "memory deny write execute, without shmat: not the directive",
			rules: rule("mmap", entry(2, "AllBitsSet", "[PROT_WRITE, PROT_EXEC]"), "EPERM") +
				rule("mprotect", entry(2, "Mask", "[PROT_EXEC]"), "EPERM") +
				rule("pkey_mprotect", entry(2, "Mask", "[PROT_EXEC]"), "EPERM"),
			arch: []string{"x86_64"},
			fail: "mmap",
		},
		{
			name:  "realtime",
			rules: rule("sched_setscheduler", entry(1, "NotEqual", "[SCHED_OTHER, SCHED_BATCH, SCHED_IDLE]", "width: 64"), "EPERM"),
			arch:  []string{"x86_64"},
			want:  []string{"RestrictRealtime=yes"},
		},
		{
			name:  "realtime that also allows the deadline policy",
			rules: rule("sched_setscheduler", entry(1, "NotEqual", "[SCHED_OTHER, SCHED_BATCH, SCHED_IDLE, SCHED_DEADLINE]", "width: 64"), "EPERM"),
			arch:  []string{"x86_64"},
			fail:  "sched_setscheduler",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rel := tc.rel
			if rel == "" {
				rel = "257"
			}

			c := compileText(t, "\n  defaultAction: Allow\n  rules:"+tc.rules, Target{Architectures: tc.arch, Systemd: rel})

			out, infos, err := c.Systemd(SystemdOptions{})

			if tc.fail != "" {
				if err == nil {
					t.Fatalf("want an error naming %s, got a drop-in:\n%s", tc.fail, out)
				}

				if !strings.Contains(DiagnosticsOf(err).String(), tc.fail) || !strings.Contains(DiagnosticsOf(err).String(), "SP1040") {
					t.Errorf("want SP1040 naming %s, got %v", tc.fail, err)
				}

				return
			}

			if err != nil {
				t.Fatal(err)
			}

			for _, line := range tc.want {
				if !strings.Contains(string(out), "\n"+line+"\n") {
					t.Errorf("drop-in lacks %q:\n%s", line, out)
				}
			}

			if !strings.Contains(infos.String(), "SP2023") {
				t.Errorf("no SP2023 info: %v", infos)
			}

			// What it replaced is no longer a SystemCallFilter= line.
			if strings.Contains(string(out), "SystemCallFilter=~") {
				t.Errorf("rules left over as a filter line:\n%s", out)
			}
		})
	}
}

// TestSystemdDirectiveModelsHoldOnTheKernelFilter compiles the model of each
// directive and the rules the language lowers an equal policy to, and runs
// both over the arguments: the models are checked against the compiler, not
// only against themselves.
func TestSystemdDirectiveModelsHoldOnTheKernelFilter(t *testing.T) {
	c := compileText(t, "\n  defaultAction: Allow\n  rules:"+
		`
    - syscalls: [socket]
      matchArgs:
`+entry(0, "NotEqual", "[AF_UNIX, AF_INET, AF_INET6, AF_NETLINK]", "width: 64")+`      action: Errno
      argError: EAFNOSUPPORT
`, Target{Architectures: []string{"x86_64", "aarch64"}, Systemd: "257"})

	run := runner(t, c.Policy)

	for _, a := range c.Arches {
		nr, _ := a.Syscall("socket")

		for fam, want := range map[uint64]seccomp.Action{
			0: seccomp.ActErrno(97), 1: seccomp.ActAllow, 2: seccomp.ActAllow, 3: seccomp.ActErrno(97), 10: seccomp.ActAllow,
			16: seccomp.ActAllow, 17: seccomp.ActErrno(97), 40: seccomp.ActErrno(97), 0x100000001: seccomp.ActErrno(97),
		} {
			d := &seccomp.Data{NR: nr, Arch: a.AuditArch(), Args: [6]uint64{fam}}
			if got := run(d); got != want {
				t.Errorf("%s socket(%#x) = %v, want %v", a, fam, got, want)
			}
		}
	}
}
