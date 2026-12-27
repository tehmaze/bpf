package policy

import (
	"bufio"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/seccomp"
)

func TestBuiltins(t *testing.T) {
	if got := Builtins(); !slices.Equal(got, []string{"internet-facing-daemon", "runtime-default", "ssh-shell-development", "ssh-shell-production", "ssh-shell-staging"}) {
		t.Fatalf("Builtins() = %v", got)
	}

	if _, err := Builtin("no-such-baseline"); err == nil || !strings.Contains(err.Error(), "internet-facing-daemon") {
		t.Errorf("Builtin(unknown) = %v", err)
	}

	for _, name := range Builtins() {
		f, err := Builtin(name)
		if err != nil {
			t.Fatal(err)
		}

		if diags := f.Validate(Target{}); diags.HasErrors() {
			t.Errorf("%s: %v", name, diags)
		}

		if !strings.HasPrefix(f.Path, BuiltinPrefix) || f.Documents[0].Name() != name {
			t.Errorf("%s: path %q, name %q", name, f.Path, f.Documents[0].Name())
		}

		c, err := f.Documents[0].Compile(Target{})
		if err != nil {
			t.Fatal(err)
		}

		// OCI has no per-architecture rules, so it is written per ABI.
		for _, a := range seccomp.Arches() {
			one, err := f.Documents[0].Compile(Target{Architectures: []string{a.String()}})
			if err != nil {
				t.Fatal(err)
			}

			if _, err := one.OCI(); err != nil {
				t.Errorf("%s: OCI for %s: %v", name, a, err)
			}
		}

		if _, err := c.Docker(); err != nil {
			t.Errorf("%s: Docker: %v", name, err)
		}

		if _, err := c.BPF(); err != nil {
			t.Errorf("%s: BPF: %v", name, err)
		}
	}
}

// TestBaselineVerdicts checks what the internet-facing-daemon baseline does
// with calls a daemon needs and calls it should not make.
func TestBaselineVerdicts(t *testing.T) {
	f, err := Builtin("internet-facing-daemon")
	if err != nil {
		t.Fatal(err)
	}

	c, err := f.Documents[0].Compile(Target{})
	if err != nil {
		t.Fatal(err)
	}

	if c.Policy.DefaultAction != seccomp.ActAllow {
		t.Fatalf("default %v", c.Policy.DefaultAction)
	}

	for _, a := range c.Arches {
		for _, name := range []string{"read", "write", "openat", "accept4", "epoll_wait", "setuid", "setgid", "setgroups", "chown", "sendfile", "futex", "mmap", "execve", "clone", "prctl"} {
			if _, ok := a.Syscall(name); !ok {
				continue
			}

			if got := verdict(t, c, a, name); got != seccomp.ActAllow {
				t.Errorf("%s %s: %v, want ALLOW", a, name, got)
			}
		}

		for _, name := range []string{"mount", "umount2", "ptrace", "init_module", "reboot", "settimeofday", "bpf", "perf_event_open", "keyctl", "setns", "swapon", "kexec_load", "open_by_handle_at", "process_vm_readv", "syslog"} {
			if _, ok := a.Syscall(name); !ok {
				continue
			}

			if got := verdict(t, c, a, name); got != seccomp.ActErrno(1) {
				t.Errorf("%s %s: %v, want EPERM", a, name, got)
			}
		}
	}
}

// TestBaselineTable checks that the committed source table describes the
// baseline: the same calls, a decision for each one the sources disagree on.
func TestBaselineTable(t *testing.T) {
	f, err := Builtin("internet-facing-daemon")
	if err != nil {
		t.Fatal(err)
	}

	c, err := f.Documents[0].Compile(Target{Architectures: []string{"x86_64"}})
	if err != nil {
		t.Fatal(err)
	}

	denied := map[string]bool{}

	for _, r := range c.Policy.Rules {
		if len(r.Conds) == 0 {
			denied[r.Syscall] = true
		}
	}

	file, err := os.Open("testdata/baselines/sources.tsv")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()

	inTable := map[string]bool{}
	sc := bufio.NewScanner(file)

	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "syscall\t") {
			continue
		}

		cols := strings.Split(line, "\t")
		if len(cols) != 9 {
			t.Fatalf("row %q has %d columns", line, len(cols))
		}

		name, baseline, flag, decision := cols[0], cols[6], cols[7], cols[8]
		inTable[name] = baseline == "yes"

		if want := denied[name]; (baseline == "yes") != want {
			t.Errorf("%s: table says baseline=%s, the baseline denies it: %v", name, baseline, want)
		}

		if flag == "review" && (decision == "" || decision == "UNDECIDED") {
			t.Errorf("%s: flagged for review without a decision", name)
		}
	}

	for name := range denied {
		if !inTable[name] {
			t.Errorf("%s is in the baseline but not in the table", name)
		}
	}

	t.Logf("%d calls in the table, %d denied on x86_64", len(inTable), len(denied))
}

func TestDockerDefaultFixtureIsClean(t *testing.T) {
	f, err := ParseFile("testdata/docker-default.yaml", ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}

	for _, d := range f.Documents[0].Lint(Target{}) {
		if d.Severity == SeverityWarning && d.Code != CodeBadArchKillThread {
			t.Errorf("%v", d)
		}
	}
}

// TestBaselineArgs checks the argument rules of the baseline on the compiled
// filter of every architecture: the families of socket, the namespace flags of
// clone and unshare, clone3 and personality.
func TestBaselineArgs(t *testing.T) {
	checkDaemonArgs(t, compileCase(t, "", "internet-facing-daemon", Target{}))
}

// checkDaemonArgs checks the argument rules that internet-facing-daemon and
// the ssh-shell baselines share on the compiled filter of c.
func checkDaemonArgs(t *testing.T, c *Compiled) {
	t.Helper()

	run := compiledRunner(t, c)

	type call struct {
		name string
		args []uint64
		want seccomp.Action
	}

	af := func(n string) uint64 { v, _ := Constant(n, seccomp.ArchX86_64); return v }
	flags := func(names ...string) uint64 {
		var v uint64

		for _, n := range names {
			f, _ := Constant(n, seccomp.ArchX86_64)
			v |= f
		}

		return v
	}

	threadFlags := flags("CLONE_VM", "CLONE_FS", "CLONE_FILES", "CLONE_SIGHAND", "CLONE_THREAD", "CLONE_SYSVSEM", "CLONE_SETTLS", "CLONE_PARENT_SETTID", "CLONE_CHILD_CLEARTID")

	calls := []call{
		{"socket", []uint64{af("AF_UNIX"), 1}, seccomp.ActAllow},
		{"socket", []uint64{af("AF_INET"), 1}, seccomp.ActAllow},
		{"socket", []uint64{af("AF_INET6"), 2}, seccomp.ActAllow},
		{"socket", []uint64{af("AF_NETLINK"), 3}, seccomp.ActAllow},
		{"socket", []uint64{af("AF_PACKET"), 3}, seccomp.ActErrno(97)},
		{"socket", []uint64{af("AF_ALG")}, seccomp.ActErrno(97)},
		{"socket", []uint64{0}, seccomp.ActErrno(97)},
		// Garbage in the upper half: not one of the families, so denied.
		{"socket", []uint64{0x1_0000_0001}, seccomp.ActErrno(97)},
		{"socket", []uint64{0xffff_ffff_0000_0002}, seccomp.ActErrno(97)},
		{"clone", []uint64{threadFlags | 17}, seccomp.ActAllow},
		{"clone", []uint64{threadFlags | flags("CLONE_NEWUSER")}, seccomp.ActErrno(1)},
		{"clone", []uint64{flags("CLONE_NEWNET") | 17}, seccomp.ActErrno(1)},
		{"clone", []uint64{flags("CLONE_NEWTIME")}, seccomp.ActErrno(1)},
		{"unshare", []uint64{flags("CLONE_FILES")}, seccomp.ActAllow},
		{"unshare", []uint64{flags("CLONE_NEWNS")}, seccomp.ActErrno(1)},
		{"unshare", []uint64{flags("CLONE_FS", "CLONE_NEWPID")}, seccomp.ActErrno(1)},
		{"clone3", []uint64{0, 0}, seccomp.ActErrno(38)},
		{"setns", []uint64{3, 0}, seccomp.ActErrno(1)},
		{"personality", []uint64{0}, seccomp.ActAllow},
		{"personality", []uint64{8}, seccomp.ActErrno(1)},
		{"personality", []uint64{0xffffffff}, seccomp.ActErrno(1)},
		{"personality", []uint64{0x1_0000_0000}, seccomp.ActErrno(1)},
		{"read", []uint64{0, 0, 0}, seccomp.ActAllow},
	}

	for _, a := range c.Arches {
		for _, cl := range calls {
			nr, ok := a.Syscall(cl.name)
			if !ok {
				continue
			}

			want := cl.want

			// i386 passes socket through socketcall, where no rule can test it.
			if a == seccomp.ArchI386 && cl.name == "socket" {
				want = seccomp.ActAllow
			}

			// The 32-bit ABIs compare 32 bits: garbage in the upper half is not there.
			if is32bit(a) && len(cl.args) > 0 && cl.args[0]>>32 != 0 {
				continue
			}

			d := &seccomp.Data{NR: nr, Arch: a.AuditArch()}
			copy(d.Args[:], cl.args)

			if got := run(d); got != want {
				t.Errorf("%s %s%#x = %v, want %v", a, cl.name, cl.args, got, want)
			}
		}
	}
}

// libseccompMux compiles a profile read back from Docker JSON as libseccomp
// does, which takes conditions on the calls i386 multiplexes.
var libseccompMux = seccomp.CompileOptions{Multiplexed: seccomp.MultiplexLibseccomp}

// TestBuiltinDockerGolden checks the Docker profile of every builtin, for all
// architectures in one file, against testdata/docker/<builtin>.json, and
// reads it back per architecture to the verdicts of the compiled policy.
// i386 is left out: Moby applies the argument rules to every ABI of the
// container, so there the socket rules reach socketcall, as
// TestDockerDefaultAsDSL shows for Docker's own profile.
func TestBuiltinDockerGolden(t *testing.T) {
	for _, name := range Builtins() {
		t.Run(name, func(t *testing.T) {
			c := compileCase(t, "", name, Target{})

			got, err := c.Docker()
			if err != nil {
				t.Fatal(err)
			}

			path := filepath.Join("testdata", "docker", name+".json")

			if *update {
				if err := os.WriteFile(path, got, 0o644); err != nil {
					t.Fatal(err)
				}
			}

			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			if string(got) != string(want) {
				t.Errorf("Docker output differs from %s; run go test -update", path)
			}

			for _, a := range c.Arches {
				if a == seccomp.ArchI386 {
					continue
				}

				back, err := seccomp.ParseDocker(got, seccomp.DockerOptions{Arch: a})
				if err != nil {
					t.Fatalf("ParseDocker for %v: %v", a, err)
				}

				sameVerdictsArgs(t, "ParseDocker(Docker()) on "+a.String(), c.Policy, back, seccomp.CompileOptions{}, libseccompMux, []seccomp.Arch{a}, nil)
			}
		})
	}
}
