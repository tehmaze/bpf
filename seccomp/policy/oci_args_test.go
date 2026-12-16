package policy

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/seccomp"
)

func ociRules(rules string) string {
	return "\n  defaultAction: Allow\n  rules:" + rules
}

// TestOCIRewritesRepeatedComparisons: libseccomp takes one comparison per
// argument and rule, so NotEqual with several values and a range become
// alternative rules that mean the same.
func TestOCIRewritesRepeatedComparisons(t *testing.T) {
	text := ociRules(`
    - syscalls: [socket]
      matchArgs:
` + entry(0, "NotEqual", "[1, 2, 10, 16]", "width: 64") + `      action: Errno
      argError: EAFNOSUPPORT
    - syscalls: [setsockopt]
      matchArgs:
` + entry(1, "InRange", `["3:5"]`, "width: 64") + `      action: Errno
      argError: ENOPROTOOPT
    - syscalls: [getsockopt]
      matchArgs:
` + entry(1, "NotInRange", `["0:0x7fffffffffffffff"]`, "width: 64") + `      action: Errno
      argError: ENOPROTOOPT
`)

	c := compileText(t, text, Target{Architectures: []string{"x86_64"}})

	js, err := c.OCI()
	if err != nil {
		t.Fatal(err)
	}

	// One entry for each alternative: below 1, above 16, and the gaps one by one.
	if n := strings.Count(string(js), `"SCMP_CMP_EQ"`); n != 7+5+3 {
		t.Errorf("%d equality comparisons, want 15 (7 + 5 for socket, 3 for setsockopt):\n%s", n, js)
	}

	back, err := seccomp.ParseOCI(js)
	if err != nil {
		t.Fatal(err)
	}

	back.Arches = c.Policy.Arches

	sameVerdictsArgs(t, "OCI round trip", c.Policy, back, seccomp.CompileOptions{}, seccomp.CompileOptions{}, c.Arches, nil)

	// A deny rule with values too far apart for that cannot be said.
	far := compileText(t, ociRules(`
    - syscalls: [socket]
      matchArgs:
`+entry(0, "NotEqual", "[1, 1000]", "width: 64")+`      action: Errno
      argError: EAFNOSUPPORT
`), Target{Architectures: []string{"x86_64"}})

	if _, err := far.OCI(); !errors.Is(err, seccomp.ErrNotRepresentable) {
		t.Errorf("values far apart: %v", err)
	}

	wide := compileText(t, ociRules(`
    - syscalls: [setsockopt]
      matchArgs:
`+entry(1, "InRange", `["5:1000"]`, "width: 64")+`      action: Errno
      argError: ENOPROTOOPT
`), Target{Architectures: []string{"x86_64"}})

	if _, err := wide.OCI(); !errors.Is(err, seccomp.ErrNotRepresentable) {
		t.Errorf("a wide range: %v", err)
	}

	// Docker JSON takes the same rewrite.
	if _, err := c.Docker(); err != nil {
		t.Errorf("Docker: %v", err)
	}

	// Two comparisons of one argument that are no range and no list.
	mixed := compileText(t, ociRules(`
    - syscalls: [setsockopt]
      matchArgs:
`+entry(1, "GreaterEqual", "[3]", "width: 64")+entry(1, "NotEqual", "[7]", "width: 64")+`      action: Errno
      argError: ENOPROTOOPT
`), Target{Architectures: []string{"x86_64"}})

	if _, err := mixed.OCI(); !errors.Is(err, seccomp.ErrNotRepresentable) {
		t.Errorf("mixed comparisons: %v", err)
	}
}

// TestOCIOverlap: rules that can match one call with different actions are
// refused, as libseccomp would not choose between them the way the policy
// does; conditions that exclude each other, or other architectures, are fine.
func TestOCIOverlap(t *testing.T) {
	rule := func(call, args, action string, extra ...string) string {
		return fmt.Sprintf(`
    - syscalls: [%s]
      matchArgs:
%s      action: Errno
      argError: %s
%s`, call, args, action, strings.Join(extra, ""))
	}

	for _, tc := range []struct {
		name  string
		rules string
		ok    bool
	}{
		{"same action", rule("fcntl", entry(1, "Equal", "[1]"), "EPERM") + rule("fcntl", entry(1, "LessThan", "[5]", "width: 64"), "EPERM"), true},
		{"overlapping", rule("fcntl", entry(1, "Equal", "[1]"), "EPERM") + rule("fcntl", entry(1, "LessThan", "[5]", "width: 64"), "EACCES"), false},
		{"different values", rule("fcntl", entry(1, "Equal", "[1]"), "EPERM") + rule("fcntl", entry(1, "Equal", "[2]"), "EACCES"), true},
		{"equal and above", rule("fcntl", entry(1, "Equal", "[1]", "width: 64"), "EPERM") + rule("fcntl", entry(1, "GreaterThan", "[1]", "width: 64"), "EACCES"), true},
		{"ceiling and floor", rule("fcntl", entry(1, "LessThan", "[5]", "width: 64"), "EPERM") + rule("fcntl", entry(1, "GreaterEqual", "[5]", "width: 64"), "EACCES"), true},
		{"floor and ceiling", rule("fcntl", entry(1, "GreaterThan", "[9]", "width: 64"), "EPERM") + rule("fcntl", entry(1, "LessEqual", "[9]", "width: 64"), "EACCES"), true},
		{"ceiling and floor that meet", rule("fcntl", entry(1, "LessEqual", "[5]", "width: 64"), "EPERM") + rule("fcntl", entry(1, "GreaterEqual", "[5]", "width: 64"), "EACCES"), false},
		{"masks that exclude each other", rule("fcntl", entry(1, "MaskedEqual", "[1]", "mask: 3"), "EPERM") + rule("fcntl", entry(1, "MaskedEqual", "[2]", "mask: 3"), "EACCES"), true},
		{"masks that do not", rule("fcntl", entry(1, "MaskedEqual", "[1]", "mask: 3"), "EPERM") + rule("fcntl", entry(1, "MaskedEqual", "[1]", "mask: 5"), "EACCES"), false},
		{"another argument", rule("fcntl", entry(1, "Equal", "[1]"), "EPERM") + rule("fcntl", entry(2, "Equal", "[2]"), "EACCES"), false},
		{"unconditional and conditional", `
    - syscalls: [fcntl]
      action: Allow
` + rule("fcntl", entry(1, "Equal", "[1]"), "EPERM"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := compileText(t, "\n  defaultAction: Errno\n  defaultArgError: EPERM\n  rules:"+tc.rules, Target{Architectures: []string{"x86_64"}})

			_, err := c.OCI()
			if (err == nil) != tc.ok {
				t.Errorf("OCI: %v, want ok=%v", err, tc.ok)
			}

			if err != nil && !errors.Is(err, seccomp.ErrNotRepresentable) {
				t.Errorf("error does not wrap ErrNotRepresentable: %v", err)
			}
		})
	}

	// Other architectures do not overlap.
	c := compileText(t, "\n  defaultAction: Allow\n  rules:"+
		rule("fcntl", entry(1, "Equal", "[1]"), "EPERM", "      architectures: [x86_64]\n")+
		rule("fcntl", entry(1, "Equal", "[1]"), "EACCES", "      architectures: [aarch64]\n"),
		Target{Architectures: []string{"x86_64", "aarch64"}})

	if _, err := c.Docker(); err != nil {
		t.Errorf("Docker with rules for different architectures: %v", err)
	}
}

// TestSystemdSUIDSGIDAndMore: the bigger directives, written the way a policy
// says them, and on the architectures that differ.
func TestSystemdSUIDSGIDAndMore(t *testing.T) {
	mode := "[S_ISUID, S_ISGID]"
	rules := ""

	for _, c := range []struct {
		call string
		idx  int
	}{{"chmod", 1}, {"fchmod", 1}, {"fchmodat", 2}, {"fchmodat2", 2}, {"mkdir", 1}, {"mkdirat", 2}, {"mknod", 1}, {"mknodat", 2}, {"creat", 1}} {
		rules += fmt.Sprintf("\n    - syscalls: [%s]\n      matchArgs:\n%s      action: Errno\n      argError: EPERM\n", c.call, entry(c.idx, "Mask", mode))
	}

	for _, c := range []struct {
		call string
		idx  int
	}{{"open", 1}, {"openat", 2}} {
		rules += fmt.Sprintf("\n    - syscalls: [%s]\n      matchArgs:\n%s%s      action: Errno\n      argError: EPERM\n",
			c.call, entry(c.idx, "AllBitsSet", "[O_CREAT]"), entry(c.idx+1, "Mask", mode))
	}

	rules += "\n    - syscalls: [openat2]\n      action: Errno\n      argError: ENOSYS\n"

	c := compileText(t, ociRules(rules), Target{Architectures: []string{"x86_64"}, Systemd: "257"})

	out, infos, err := c.Systemd(SystemdOptions{})
	if err != nil {
		t.Fatalf("%v\n%v", err, DiagnosticsOf(err))
	}

	if !strings.Contains(string(out), "\nRestrictSUIDSGID=yes\n") || !strings.Contains(infos.String(), "RestrictSUIDSGID=yes") {
		t.Errorf("no RestrictSUIDSGID=yes:\n%s\n%v", out, infos)
	}

	// Before 252 (the pinned v252.39) there is no fchmodat2 rule in the
	// directive, so a policy that has one is not the directive; without it,
	// it is.
	old, err := Parse([]byte(header+ociRules(rules)), ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}

	cOld, err := old.Documents[0].Compile(Target{Architectures: []string{"x86_64"}, Systemd: "249"})
	if err != nil {
		t.Fatal(err)
	}

	if _, _, err := cOld.Systemd(SystemdOptions{}); err == nil {
		t.Error("systemd 249 has no fchmodat2 rule in RestrictSUIDSGID=, so a policy with one is not that directive")
	}

	// The architectures that differ in MemoryDenyWriteExecute=: i386 filters
	// mmap2 and denies mmap, arm filters mmap2 and shmat. From 255 the
	// directive is prctl(PR_SET_MDWE), not a filter, so these are for 252.
	wx := func(call string, idx int, op, vals string) string {
		return fmt.Sprintf("\n    - syscalls: [%s]\n      matchArgs:\n%s      action: Errno\n      argError: EPERM\n", call, entry(idx, op, vals))
	}

	i386 := wx("mmap2", 2, "AllBitsSet", "[PROT_WRITE, PROT_EXEC]") + wx("mprotect", 2, "Mask", "[PROT_EXEC]") + wx("pkey_mprotect", 2, "Mask", "[PROT_EXEC]") +
		"\n    - syscalls: [mmap]\n      action: Errno\n      argError: EPERM\n"

	ci := compileText(t, ociRules(i386), Target{Architectures: []string{"x86"}, Systemd: "252"})

	if out, _, err := ci.Systemd(SystemdOptions{}); err != nil || !strings.Contains(string(out), "MemoryDenyWriteExecute=yes") {
		t.Errorf("i386: %v\n%s", err, out)
	}

	arm := wx("mmap2", 2, "AllBitsSet", "[PROT_WRITE, PROT_EXEC]") + wx("mprotect", 2, "Mask", "[PROT_EXEC]") + wx("pkey_mprotect", 2, "Mask", "[PROT_EXEC]") +
		wx("shmat", 2, "Mask", "[SHM_EXEC]")

	ca := compileText(t, ociRules(arm), Target{Architectures: []string{"arm"}, Systemd: "252"})

	c257 := compileText(t, ociRules(arm), Target{Architectures: []string{"arm"}, Systemd: "257"})

	if out, _, err := c257.Systemd(SystemdOptions{}); err == nil {
		t.Errorf("systemd 257 uses prctl(PR_SET_MDWE) for MemoryDenyWriteExecute=, not the filter, yet a drop-in was written:\n%s", out)
	}

	if out, _, err := ca.Systemd(SystemdOptions{}); err != nil || !strings.Contains(string(out), "MemoryDenyWriteExecute=yes") {
		t.Errorf("arm: %v\n%s", err, out)
	}

	// NoReset leaves the empty assignments out.
	af := compileText(t, ociRules(`
    - syscalls: [socket]
      matchArgs:
`+entry(0, "NotEqual", "[AF_UNIX]", "width: 64")+`      action: Errno
      argError: EAFNOSUPPORT
`), Target{Architectures: []string{"x86_64"}, Systemd: "257"})

	nr, _, err := af.Systemd(SystemdOptions{NoReset: true})
	if err != nil {
		t.Fatal(err)
	}

	if strings.Contains(string(nr), "RestrictAddressFamilies=\n") || !strings.Contains(string(nr), "RestrictAddressFamilies=AF_UNIX\n") {
		t.Errorf("NoReset:\n%s", nr)
	}
}
