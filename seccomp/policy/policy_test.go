package policy

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/seccomp"
)

// header is the start of every document the tests write.
const header = "apiVersion: seccomp.tehmaze.github.io/v1alpha1\nkind: SeccompPolicy\nmetadata:\n  name: t\nspec:\n"

// compileText parses and compiles one document.
func compileText(t *testing.T, body string, target Target) *Compiled {
	t.Helper()

	f, err := Parse([]byte(header+body), ParseOptions{Filename: "t.yaml"})
	if err != nil {
		t.Fatal(err)
	}

	c, err := f.Documents[0].Compile(target)
	if err != nil {
		t.Fatal(err)
	}

	return c
}

// verdict evaluates the compiled policy for a call by name.
func verdict(t *testing.T, c *Compiled, arch seccomp.Arch, name string) seccomp.Action {
	t.Helper()

	nr, ok := arch.Syscall(name)
	if !ok {
		t.Fatalf("%s has no %s", arch, name)
	}

	return c.Policy.Evaluate(arch, &seccomp.Data{NR: nr, Arch: arch.AuditArch()})
}

func TestSelectorsLeftToRight(t *testing.T) {
	c := compileText(t, `
  defaultAction: Errno
  defaultArgError: EPERM
  groups:
    "@io": [read, write, "@open"]
  rules:
    - syscalls: ["@io", "!creat", "!@open", openat, "!openat", read]
      action: Allow
`, Target{Architectures: []string{"x86_64"}})

	for name, want := range map[string]seccomp.Action{
		"read":   seccomp.ActAllow, // added again after nothing removed it
		"write":  seccomp.ActAllow,
		"open":   seccomp.ActErrno(1), // removed with the group
		"openat": seccomp.ActErrno(1), // added, then removed
		"creat":  seccomp.ActErrno(1),
		"close":  seccomp.ActErrno(1), // not named at all
	} {
		if got := verdict(t, c, seccomp.ArchX86_64, name); got != want {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
	}
}

func TestMostRestrictiveWins(t *testing.T) {
	c := compileText(t, `
  defaultAction: Allow
  rules:
    - syscalls: [read, write, close, dup]
      action: Errno
      argError: EACCES
    - syscalls: [read, write]
      action: Errno
      argError: EPERM
    - syscalls: [read]
      action: KillProcess
    - syscalls: [dup]
      action: Log
`, Target{Architectures: []string{"x86_64"}})

	for name, want := range map[string]seccomp.Action{
		"read":  seccomp.ActKillProcess,
		"write": seccomp.ActErrno(1), // smaller errno first
		"close": seccomp.ActErrno(13),
		"dup":   seccomp.ActErrno(13), // errno beats log
		"dup2":  seccomp.ActAllow,
	} {
		if got := verdict(t, c, seccomp.ArchX86_64, name); got != want {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
	}

	// The compiled policy has one rule per call.
	seen := map[string]bool{}

	for _, r := range c.Policy.Rules {
		if seen[r.Syscall] {
			t.Errorf("two rules for %s", r.Syscall)
		}

		seen[r.Syscall] = true
	}
}

func TestPerArchRules(t *testing.T) {
	text := `
  defaultAction: Errno
  defaultArgError: EPERM
  rules:
    - syscalls: [read, open]
      action: Allow
    - syscalls: [open]
      action: Errno
      argError: EACCES
      architectures: [aarch64]
`
	c := compileText(t, text, Target{Architectures: []string{"x86_64", "aarch64"}})

	if got := verdict(t, c, seccomp.ArchX86_64, "open"); got != seccomp.ActAllow {
		t.Errorf("x86_64 open: %v", got)
	}

	// aarch64 has no open: the rule for it is not an error, and read is one
	// rule for both.
	if _, ok := seccomp.ArchAARCH64.Syscall("open"); ok {
		t.Fatal("test assumes aarch64 has no open")
	}

	reads := 0

	for _, r := range c.Policy.Rules {
		if r.Syscall == "read" {
			reads++

			if len(r.Arches) != 0 {
				t.Errorf("read is limited to %v", r.Arches)
			}
		}
	}

	if reads != 1 {
		t.Errorf("%d rules for read", reads)
	}

	// The same call differs by architecture where both have it.
	c = compileText(t, `
  defaultAction: Errno
  defaultArgError: EPERM
  rules:
    - syscalls: [read]
      action: Allow
    - syscalls: [read]
      action: Errno
      argError: EACCES
      architectures: [aarch64]
`, Target{Architectures: []string{"x86_64", "aarch64"}})

	if got := verdict(t, c, seccomp.ArchX86_64, "read"); got != seccomp.ActAllow {
		t.Errorf("x86_64 read: %v", got)
	}

	if got := verdict(t, c, seccomp.ArchAARCH64, "read"); got != seccomp.ActErrno(13) {
		t.Errorf("aarch64 read: %v", got)
	}

	if _, err := c.OCI(); !errors.Is(err, ErrPerArch) {
		t.Errorf("OCI of per-architecture rules: %v", err)
	}

	if _, err := c.Docker(); err != nil {
		t.Errorf("Docker of per-architecture rules: %v", err)
	}

	// A single architecture needs no per-architecture rule.
	one := compileText(t, `
  defaultAction: Errno
  defaultArgError: EPERM
  rules:
    - syscalls: [read]
      action: Allow
      architectures: [x86_64]
`, Target{Architectures: []string{"x86_64"}})

	if js, err := one.OCI(); err != nil || !strings.Contains(string(js), `"read"`) {
		t.Errorf("OCI of one architecture: %v\n%s", err, js)
	}
}

func TestKernelGating(t *testing.T) {
	// Group members the target kernel lacks are left out; names written out
	// stay.
	c := compileText(t, `
  defaultAction: Allow
  rules:
    - syscalls: ["@io-uring", "!io_uring_register", futex_waitv]
      action: Errno
      argError: EPERM
`, Target{Architectures: []string{"x86_64"}, Kernel: "4.19"})

	names := map[string]bool{}
	for _, r := range c.Policy.Rules {
		names[r.Syscall] = true
	}

	if names["io_uring_setup"] || names["io_uring_enter"] {
		t.Errorf("group members from kernel 5.1 are in a 4.19 policy: %v", names)
	}

	if !names["futex_waitv"] {
		t.Error("a name written out is dropped for the kernel")
	}

	// A new kernel has them.
	c = compileText(t, `
  defaultAction: Allow
  rules:
    - syscalls: ["@io-uring"]
      action: Errno
      argError: EPERM
`, Target{Architectures: []string{"x86_64"}, Kernel: "6.1"})

	if len(c.Policy.Rules) != 3 {
		t.Errorf("%d rules for @io-uring on 6.1", len(c.Policy.Rules))
	}
}

func TestActionFallback(t *testing.T) {
	text := `
  defaultAction: Allow
  target:
    kernel: "4.19"
    actionFallback: Downgrade
  rules:
    - syscalls: [ptrace]
      action: KillProcess
    - syscalls: [mount]
      action: Log
    - syscalls: [reboot]
      action: Notify
`
	c := compileText(t, text, Target{Architectures: []string{"x86_64"}})

	// Only Notify (5.0) is newer than the target.
	for name, want := range map[string]seccomp.Action{"ptrace": seccomp.ActKillProcess, "mount": seccomp.ActLog, "reboot": seccomp.ActKillThread} {
		if got := verdict(t, c, seccomp.ArchX86_64, name); got != want {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
	}

	if _, err := c.BPF(); err != nil {
		t.Errorf("BPF with downgraded actions: %v", err)
	}

	infos := 0

	for _, d := range c.Diags {
		if d.Code == CodeDowngrade {
			infos++
		}
	}

	if infos != 1 {
		t.Errorf("%d downgrade infos in %v", infos, c.Diags)
	}

	// The same policy fails with the default fallback.
	f, _ := Parse([]byte(header+text), ParseOptions{})
	if _, err := f.Documents[0].Compile(Target{ActionFallback: "Error"}); err == nil {
		t.Error("compiled with actions the kernel lacks")
	}
}

func TestOverrideTarget(t *testing.T) {
	f, _ := Parse([]byte(header+`
  defaultAction: Allow
  target:
    architectures: [aarch64]
    kernel: "5.10"
`), ParseOptions{})
	d := f.Documents[0]

	c, err := d.Compile(Target{})
	if err != nil || len(c.Arches) != 1 || c.Arches[0] != seccomp.ArchAARCH64 || c.Kernel.String() != "5.10" {
		t.Fatalf("document target: %v %v", c, err)
	}

	c, err = d.Compile(Target{Architectures: []string{"x86_64", "x86_64"}, Kernel: "latest"})
	if err != nil || len(c.Arches) != 1 || c.Arches[0] != seccomp.ArchX86_64 || !c.Kernel.IsZero() {
		t.Fatalf("override: %v %v", c, err)
	}

	if diags := d.Validate(Target{Architectures: []string{"vax"}}); !diags.HasErrors() || diags[0].Code != CodeArch {
		t.Errorf("override with a bad architecture: %v", diags)
	}

	if _, err := d.Compile(Target{Kernel: "x"}); err == nil {
		t.Error("compiled with a bad kernel override")
	}
}

func TestCompileErrorsAreDiagnostics(t *testing.T) {
	f, _ := Parse([]byte(header+"  defaultAction: Nope\n"), ParseOptions{Filename: "bad.yaml"})

	_, err := f.Documents[0].Compile(Target{})

	var ds Diagnostics
	if !errors.As(err, &ds) || len(ds) == 0 || !strings.HasPrefix(err.Error(), "bad.yaml:") {
		t.Fatalf("got %v", err)
	}
}

func TestRuntimePassThrough(t *testing.T) {
	c := compileText(t, `
  defaultAction: Allow
  runtime:
    flags: [SECCOMP_FILTER_FLAG_LOG, SECCOMP_FILTER_FLAG_TSYNC]
    listenerPath: /run/supervisor.sock
    listenerMetadata: "meta"
  rules:
    - syscalls: [mount]
      action: Notify
`, Target{Architectures: []string{"x86_64"}})

	for name, encode := range map[string]func() ([]byte, error){"OCI": c.OCI, "Docker": c.Docker} {
		js, err := encode()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		var got struct {
			Flags            []string `json:"flags"`
			ListenerPath     string   `json:"listenerPath"`
			ListenerMetadata string   `json:"listenerMetadata"`
		}

		if err := json.Unmarshal(js, &got); err != nil {
			t.Fatalf("%s: %v\n%s", name, err, js)
		}

		if !slices.Equal(got.Flags, []string{"SECCOMP_FILTER_FLAG_LOG", "SECCOMP_FILTER_FLAG_TSYNC"}) ||
			got.ListenerPath != "/run/supervisor.sock" || got.ListenerMetadata != "meta" {
			t.Errorf("%s: %+v", name, got)
		}
	}

	// Without runtime fields the output is the encoder's own.
	plain := compileText(t, "  defaultAction: Allow\n", Target{Architectures: []string{"x86_64"}})

	js, err := plain.OCI()
	if err != nil || strings.Contains(string(js), "flags") {
		t.Errorf("plain OCI: %v\n%s", err, js)
	}

	if _, err := addRuntime([]byte("[]"), Runtime{Flags: []string{"x"}}); err == nil {
		t.Error("addRuntime into a non-object")
	}
}

func TestUnknownSyscallsOption(t *testing.T) {
	c := compileText(t, `
  defaultAction: Errno
  defaultArgError: EPERM
  unknownSyscallsArgError: ENOSYS
  rules:
    - syscalls: [read, write, close, openat, fstat]
      action: Allow
`, Target{Architectures: []string{"x86_64"}})

	if c.Options.UnknownSyscalls != seccomp.UnknownSyscallsErrno || c.Options.UnknownSyscallErrno != 38 {
		t.Fatalf("options: %+v", c.Options)
	}

	prog, err := c.BPF()
	if err != nil {
		t.Fatal(err)
	}

	f, err := seccomp.NewFilter(prog, binary.LittleEndian)
	if err != nil {
		t.Fatal(err)
	}

	act, _ := f.Run(&seccomp.Data{NR: 1000, Arch: seccomp.ArchX86_64.AuditArch()})
	if act != seccomp.ActErrno(38) {
		t.Errorf("unknown call: %v, want ENOSYS", act)
	}

	act, _ = f.Run(&seccomp.Data{NR: 0, Arch: seccomp.ArchX86_64.AuditArch()})
	if act != seccomp.ActAllow {
		t.Errorf("read: %v", act)
	}
}

func TestBadArchAction(t *testing.T) {
	c := compileText(t, `
  defaultAction: Allow
  badArchAction: KillProcess
`, Target{Architectures: []string{"x86_64"}})

	if c.Policy.BadArchAction != seccomp.ActKillProcess {
		t.Errorf("BadArchAction %v", c.Policy.BadArchAction)
	}

	if _, err := c.OCI(); err == nil {
		t.Error("OCI cannot say a bad architecture action other than KillThread")
	}
}

func TestLintNothingToSay(t *testing.T) {
	f, _ := Parse([]byte(header+"  defaultAction: Errno\n"), ParseOptions{})

	// A document with errors has nothing to lint.
	if ds := f.Documents[0].Lint(Target{}); !ds.HasErrors() {
		t.Errorf("lint of a bad document: %v", ds)
	}
}

func TestErrno(t *testing.T) {
	for in, want := range map[string]uint16{"EPERM": 1, "1": 1, "-1": 1, "0x1": 1, "ENOSYS": 38, "-38": 38, "EWOULDBLOCK": 11, "EAGAIN": 11, " EACCES ": 13, "4095": 4095} {
		if got, err := ParseErrno(in, false); err != nil || got != want {
			t.Errorf("ParseErrno(%q) = %d, %v; want %d", in, got, err, want)
		}
	}

	if got, err := ParseErrno("0", true); err != nil || got != 0 {
		t.Errorf("ParseErrno(0, allowZero) = %d, %v", got, err)
	}

	for _, in := range []string{"0", "4096", "-4096", "EPREM", "", "ESOMETHING", "x"} {
		if _, err := ParseErrno(in, false); err == nil {
			t.Errorf("ParseErrno(%q) succeeded", in)
		}
	}

	if got := ErrnoName(1); got != "EPERM" {
		t.Errorf("ErrnoName(1) = %q", got)
	}

	if got := ErrnoName(11); got != "EAGAIN" {
		t.Errorf("ErrnoName(11) = %q, want EAGAIN", got)
	}

	if got := ErrnoName(0xffff); got != "" {
		t.Errorf("ErrnoName(65535) = %q", got)
	}

	// The table is the asm-generic one: 133 numbers, no gaps.
	seen := map[uint16]bool{}
	for _, n := range errnoTable {
		seen[n] = true
	}

	for n := uint16(1); n <= 133; n++ {
		if n == 41 || n == 58 { // unused in asm-generic
			continue
		}

		if !seen[n] {
			t.Errorf("errno %d missing from the table", n)
		}
	}
}

func TestEditDistance(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"", "", 0}, {"abc", "abc", 0}, {"abc", "abd", 1}, {"abc", "", 3}, {"kitten", "sitting", 3}} {
		if got := editDistance(c.a, c.b); got != c.want {
			t.Errorf("editDistance(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}

	if got := closest([]string{"read", "write"}, "wirte"); got != "write" {
		t.Errorf("closest = %q", got)
	}

	if got := closest([]string{"read", "write"}, "zzzzzzz"); got != "" {
		t.Errorf("closest = %q", got)
	}
}

func TestDiagnosticsFormat(t *testing.T) {
	d := Diagnostic{Pos: Pos{File: "a.yaml", Line: 3, Column: 7}, Severity: SeverityWarning, Code: "SP2001", Rule: "r", Msg: "m"}
	if got, want := d.String(), "a.yaml:3:7: warning SP2001: m (rule r)"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}

	if got := (Pos{File: "x"}).String(); got != "x" {
		t.Errorf("Pos without line: %q", got)
	}

	if got := (Pos{Line: 1, Column: 2}).String(); got != "1:2" {
		t.Errorf("Pos without file: %q", got)
	}

	var ds Diagnostics
	if ds.Err() != nil {
		t.Error("empty diagnostics are an error")
	}

	ds = append(ds, Diagnostic{Severity: SeverityInfo, Code: "SP2007", Msg: "i"})
	if ds.Err() != nil || ds.Error() != "" {
		t.Errorf("infos are errors: %v", ds.Err())
	}

	ds = append(ds, Diagnostic{Severity: SeverityError, Code: "SP1001", Msg: "e"})
	if ds.Err() == nil || ds.Error() != "error SP1001: e" {
		t.Errorf("Error() = %q", ds.Error())
	}

	for sev, want := range map[Severity]string{SeverityError: "error", SeverityWarning: "warning", SeverityInfo: "info"} {
		if sev.String() != want {
			t.Errorf("%d: %s", sev, sev)
		}
	}
}
