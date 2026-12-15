package policy

import (
	"bufio"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/seccomp"
)

func TestBuiltins(t *testing.T) {
	if got := Builtins(); !slices.Equal(got, []string{"internet-facing-daemon"}) {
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
