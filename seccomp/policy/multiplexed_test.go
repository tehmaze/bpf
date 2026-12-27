package policy

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/tehmaze/bpf/seccomp"
)

// multiplexedDoc is a document for x86_64 and i386 that denies by default.
func multiplexedDoc(t *testing.T, rules string) *Document {
	t.Helper()

	f, err := Parse([]byte(header+"  target:\n    architectures: [x86_64, x86]\n  defaultAction: Errno\n  defaultArgError: EPERM\n  rules:\n"+rules), ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}

	return f.Documents[0]
}

// ipcSemop is ipc(SEMOP) as i386 makes it.
func ipcSemop() *seccomp.Data {
	return &seccomp.Data{NR: 117, Arch: seccomp.ArchI386.AuditArch(), Args: [6]uint64{1}}
}

// TestMultiplexedScope: semop has no i386 number, yet a rule without
// architectures reaches i386 through ipc, so a scope that leaves i386 out
// has to stay on the compiled rule.
func TestMultiplexedScope(t *testing.T) {
	i386 := seccomp.ArchI386

	tests := []struct {
		name  string
		arch  string
		allow bool
	}{
		{"unscoped", "", true},
		{"x86_64 only", "      architectures: [x86_64]\n", false},
		{"i386 only", "      architectures: [x86]\n", true},
		{"both", "      architectures: [x86_64, x86]\n", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := multiplexedDoc(t, "    - syscalls: [semop]\n      action: Allow\n"+tt.arch).Compile(Target{})
			if err != nil {
				t.Fatal(err)
			}

			want := seccomp.ActErrno(1)
			if tt.allow {
				want = seccomp.ActAllow
			}

			if got := c.Policy.Evaluate(i386, ipcSemop()); got != want {
				t.Errorf("ipc(SEMOP) on i386: %v, want %v (rules %+v)", got, want, c.Policy.Rules)
			}
		})
	}
}

// TestMultiplexedScopeDominated: the rule that a stricter one hides on
// x86_64 still reaches i386.
func TestMultiplexedScopeDominated(t *testing.T) {
	c, err := multiplexedDoc(t, `    - syscalls: [semop]
      action: Allow
    - syscalls: [semop]
      action: KillProcess
      architectures: [x86_64]
`).Compile(Target{})
	if err != nil {
		t.Fatal(err)
	}

	if got := c.Policy.Evaluate(seccomp.ArchI386, ipcSemop()); got != seccomp.ActAllow {
		t.Errorf("ipc(SEMOP) on i386: %v, want Allow (rules %+v)", got, c.Policy.Rules)
	}
}

// TestMultiplexedScopeLayer: the scope holds when the rules are stacked on a
// layer.
func TestMultiplexedScopeLayer(t *testing.T) {
	base := filepath.Join(t.TempDir(), "base.yaml")
	if err := os.WriteFile(base, []byte(header+"  defaultAction: Allow\n  rules:\n    - syscalls: [mount]\n      action: Errno\n      argError: EPERM\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	f, err := Parse([]byte(header+`  target:
    architectures: [x86_64, x86]
  extends:
    - path: `+base+`
  defaultAction: Errno
  defaultArgError: EPERM
  rules:
    - syscalls: [semop, read]
      action: Allow
      architectures: [x86_64]
`), ParseOptions{Filename: filepath.Join(filepath.Dir(base), "top.yaml")})
	if err != nil {
		t.Fatal(err)
	}

	c, err := f.Documents[0].Compile(Target{})
	if err != nil {
		t.Fatal(err)
	}

	if got := c.Policy.Evaluate(seccomp.ArchI386, ipcSemop()); got != seccomp.ActErrno(1) {
		t.Errorf("ipc(SEMOP) on i386: %v, want Errno (rules %+v)", got, c.Policy.Rules)
	}
}

// TestMultiplexedConditionUnnumbered: a condition on a call that i386 only
// has through a multiplexer is a diagnostic, not a failure of BPF.
func TestMultiplexedConditionUnnumbered(t *testing.T) {
	for _, call := range []string{"semop", "send", "accept"} {
		rule := "    - syscalls: [" + call + "]\n      matchArgs:\n" + entry(0, "Equal", "[1]") + "      action: Allow\n"

		for _, target := range []Target{{}, {Architectures: []string{"x86"}}} {
			diags := multiplexedDoc(t, rule).Validate(target)
			if len(codes(diags, CodeMultiplexed)) != 1 {
				t.Errorf("%s %v: want %s, got %q", call, target.Architectures, CodeMultiplexed, diags)
			}
		}

		c, err := multiplexedDoc(t, rule+"      architectures: [x86_64]\n").Compile(Target{})
		if err != nil {
			t.Fatalf("%s scoped to x86_64: %v", call, err)
		}

		if _, err := c.BPF(); err != nil {
			t.Errorf("%s scoped to x86_64: %v", call, err)
		}
	}
}

// TestMultiplexedScopeReported: the digest and the manifest tell a rule that
// reaches i386 through a multiplexer from one that does not.
func TestMultiplexedScopeReported(t *testing.T) {
	var digests []string

	for _, tt := range []struct {
		scope  string
		listed bool
	}{
		{"", true},
		{"      architectures: [x86_64]\n", false},
	} {
		d := multiplexedDoc(t, "    - syscalls: [semop]\n      action: Allow\n"+tt.scope)

		c, err := d.Compile(Target{})
		if err != nil {
			t.Fatal(err)
		}

		if got := slices.Contains(c.Manifest().Syscalls["x86"]["ALLOW"], "semop"); got != tt.listed {
			t.Errorf("scope %q: semop in the manifest of x86: %v, want %v", tt.scope, got, tt.listed)
		}

		digest, err := documentDigest(d, "t")
		if err != nil {
			t.Fatal(err)
		}

		digests = append(digests, digest)
	}

	if digests[0] == digests[1] {
		t.Errorf("both scopes have the digest %s", digests[0])
	}
}
