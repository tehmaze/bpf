package yamlprofile_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/seccomp"
	"github.com/tehmaze/bpf/seccomp/yamlprofile"
)

func TestSyntaxErrorPosition(t *testing.T) {
	_, err := yamlprofile.ParseSPO([]byte("a: [\n"), yamlprofile.SPOOptions{})
	var e *yamlprofile.Error
	if !errors.As(err, &e) || e.Unwrap() == nil || e.Line == 0 {
		t.Fatalf("error %v", err)
	}
	if !strings.HasPrefix(err.Error(), "2:") && !strings.HasPrefix(err.Error(), "1:") {
		t.Errorf("message %q", err)
	}
}

func TestGoSeccompSpellings(t *testing.T) {
	const doc = `
seccomp:
  default_action: ALLOW
  syscalls:
  - action: Errno
    names_with_args:
    - name: socket
      arguments:
      - {position: 0, operation: equal, value: "0x10"}
`
	p, err := yamlprofile.ParseGoSeccomp([]byte(doc), yamlprofile.GoSeccompOptions{Arch: seccomp.ArchX86_64})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Rules) != 1 || p.Rules[0].Conds[0].Value != 16 || p.Rules[0].Action != seccomp.ActErrno(1) {
		t.Errorf("rules %+v", p.Rules)
	}
	for _, bad := range []string{
		"seccomp: {default_action: allow, syscalls: [{action: allow, names: [read]}]}\ndefault_action: allow\n",
		"default_action: allow\nsyscalls: [{action: allow, names_with_args: [{name: read, arguments: [{argument: 0, position: 1, operation: Equal}]}]}]\n",
		"default_action: allow\nsyscalls: [{action: allow, names_with_args: [{name: read, arguments: []}]}]\n",
		"default_action: allow\nsyscalls: [{action: allow, names_with_args: [{name: read, arguments: [{operation: Equal, value: -1}]}]}]\n",
	} {
		if _, err := yamlprofile.ParseGoSeccomp([]byte(bad), yamlprofile.GoSeccompOptions{Arch: seccomp.ArchX86_64}); err == nil {
			t.Errorf("accepted:\n%s", bad)
		}
	}
	if _, err := yamlprofile.ParseGoSeccomp([]byte("default_action: allow\nsyscalls: [{action: allow, names_with_args: [{name: read, arguments: [{operation: Equal, value: 0x100000000}]}]}]\n"),
		yamlprofile.GoSeccompOptions{Arch: seccomp.ArchI386}); err == nil {
		t.Error("33-bit value on i386 accepted")
	}
}

func TestGoSeccompTooComplex(t *testing.T) {
	// An earlier allow with many bit conditions, then a stricter group: the
	// complement needs too many rules.
	var sb strings.Builder
	sb.WriteString("default_action: errno\nsyscalls:\n- action: allow\n  names_with_args:\n")
	for i := range 20 {
		sb.WriteString("  - name: read\n    arguments:\n")
		for j := range 3 {
			sb.WriteString("    - {argument: " + string(rune('0'+j)) + ", operation: BitsSet, value: " + strings.Repeat("0xff", 1) + string(rune('0'+i%10)) + "}\n")
		}
	}
	sb.WriteString("- action: kill_process\n  names: [read]\n")
	_, err := yamlprofile.ParseGoSeccomp([]byte(sb.String()), yamlprofile.GoSeccompOptions{Arch: seccomp.ArchX86_64})
	if !errors.Is(err, yamlprofile.ErrTooComplex) {
		t.Errorf("error %v", err)
	}
}
