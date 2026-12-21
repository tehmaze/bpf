package policy

import (
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/seccomp"
)

func TestBuiltinGroups(t *testing.T) {
	if got := GroupsVersion(); got != 1 {
		t.Errorf("GroupsVersion = %d", got)
	}

	groups := BuiltinGroups()
	if len(groups) < 40 {
		t.Fatalf("%d groups", len(groups))
	}

	names := builtinGroupNames()
	if !slices.IsSorted(names) {
		t.Error("groups are not in name order")
	}

	for _, g := range groups {
		if !groupNameRE.MatchString("@"+g.Name) || strings.HasPrefix(g.Name, systemdPrefix) {
			t.Errorf("group name %q", g.Name)
		}

		if g.Description == "" || g.Rationale == "" {
			t.Errorf("@%s lacks a description or a rationale", g.Name)
		}

		if !strings.HasSuffix(g.Description, ".") {
			t.Errorf("@%s: description %q does not end in a full stop", g.Name, g.Description)
		}

		list, err := Expand(g.Name)
		if err != nil || len(list) == 0 {
			t.Errorf("Expand(%s) = %v, %v", g.Name, list, err)
		}

		// Every name is a call of some architecture: a name no table has
		// would be dead weight.
		for _, n := range list {
			if !knownSomewhere(n) {
				t.Errorf("@%s names %s, which no architecture has", g.Name, n)
			}
		}

		// Members are sorted-unique names or groups that exist.
		for _, m := range g.Syscalls {
			sel, ok := parseSelector(m)
			if !ok || sel.neg {
				t.Errorf("@%s: member %q", g.Name, m)

				continue
			}

			if sel.group && !isBuiltin(sel.name) {
				t.Errorf("@%s includes unknown group %s", g.Name, m)
			}

			if findCycle(nil, g.Name) != nil {
				t.Errorf("@%s is in a cycle", g.Name)
			}
		}
	}

	// The order of the data file is the order of the list, without
	// duplicates inside a group.
	for _, g := range groups {
		seen := map[string]bool{}

		for _, m := range g.Syscalls {
			if seen[m] {
				t.Errorf("@%s lists %s twice", g.Name, m)
			}

			seen[m] = true
		}
	}

	if _, err := Expand("no-such-group"); err == nil {
		t.Error("Expand of an unknown group succeeded")
	}
}

func knownSomewhere(name string) bool {
	for _, a := range seccomp.Arches() {
		if _, ok := a.Syscall(name); ok {
			return true
		}
	}

	return false
}

// TestGroupCounts logs the size of each group on two architectures, which
// the documentation quotes.
func TestGroupCounts(t *testing.T) {
	total := 0

	for _, g := range BuiltinGroups() {
		set, _ := (&expander{}).group(g.Name)

		var x86, arm int

		for n := range set {
			if _, ok := seccomp.ArchX86_64.Syscall(n); ok {
				x86++
			}

			if _, ok := seccomp.ArchAARCH64.Syscall(n); ok {
				arm++
			}
		}

		total += len(set)

		t.Logf("@%-14s %3d names, %3d on x86_64, %3d on aarch64", g.Name, len(set), x86, arm)
	}

	t.Logf("%d group memberships", total)
}

func TestSystemdGroupSelector(t *testing.T) {
	c := compileText(t, `
  groupVersions:
    systemd: "252"
  defaultAction: Allow
  rules:
    - syscalls: ["@systemd:mount", "!umount2"]
      action: Errno
      argError: EPERM
`, Target{Architectures: []string{"x86_64"}})

	if got := verdict(t, c, seccomp.ArchX86_64, "mount"); got != seccomp.ActErrno(1) {
		t.Errorf("mount: %v", got)
	}

	if got := verdict(t, c, seccomp.ArchX86_64, "umount2"); got != seccomp.ActAllow {
		t.Errorf("umount2: %v", got)
	}

	// The pin decides what the group means: @known does not exist before
	// systemd 249.
	f, _ := Parse([]byte(header+`
  groupVersions:
    systemd: "245"
  defaultAction: Allow
  rules:
    - syscalls: ["@systemd:known"]
      action: Allow
`), ParseOptions{})
	if diags := f.Validate(Target{}); !diags.HasErrors() {
		t.Error("@systemd:known accepted for systemd 245")
	}
}

func TestUserGroupsNest(t *testing.T) {
	c := compileText(t, `
  defaultAction: Allow
  groups:
    "@inner": [read]
    "@outer": ["@inner", write, "!read"]
  rules:
    - syscalls: ["@outer"]
      action: Errno
      argError: EPERM
`, Target{Architectures: []string{"x86_64"}})

	if got := verdict(t, c, seccomp.ArchX86_64, "write"); got != seccomp.ActErrno(1) {
		t.Errorf("write: %v", got)
	}

	if got := verdict(t, c, seccomp.ArchX86_64, "read"); got != seccomp.ActAllow {
		t.Errorf("read: %v (removed inside the group)", got)
	}
}

// TestBuiltinGroupsMatchSeccomp checks that package seccomp, which has its
// own generated copy of groups.yaml, expands every group as this package does.
func TestBuiltinGroupsMatchSeccomp(t *testing.T) {
	groups := BuiltinGroups()
	if got := seccomp.Groups(); len(got) != len(groups) {
		t.Fatalf("seccomp has %d groups, groups.yaml %d", len(got), len(groups))
	}

	for _, g := range groups {
		want, err := Expand(g.Name)
		if err != nil {
			t.Fatal(err)
		}

		got, err := seccomp.ExpandGroup("@" + g.Name)
		if err != nil {
			t.Fatal(err)
		}

		if !slices.Equal(got, want) {
			t.Errorf("@%s: seccomp.ExpandGroup = %v, policy.Expand = %v", g.Name, got, want)
		}
	}
}

func TestCallFamilySelectors(t *testing.T) {
	sel, ok := parseSelector("@call:mkdir")
	if !ok || !sel.group || sel.name != "call:mkdir" {
		t.Fatalf("parseSelector(@call:mkdir) = %+v, %v", sel, ok)
	}

	for _, bad := range []string{"call:mkdir", "@foo:mkdir", "!call:mkdir"} {
		if _, ok := parseSelector(bad); ok {
			t.Errorf("parseSelector(%q) accepted", bad)
		}
	}

	set, ok := (&expander{}).group("call:mkdir")
	if !ok || len(set) != 2 {
		t.Fatalf("@call:mkdir = %v, %v", set, ok)
	}

	if _, ok := (&expander{}).group("call:nope"); ok {
		t.Error("@call:nope expanded")
	}
}

func TestCallFamilyInPolicy(t *testing.T) {
	c := compileText(t, `
  defaultAction: Allow
  rules:
    - syscalls: ["@call:mkdir"]
      action: Errno
      argError: EPERM
`, Target{Architectures: []string{"x86_64", "aarch64"}})

	// aarch64 has no mkdir: the family reaches the call it has.
	for _, tc := range []struct {
		arch seccomp.Arch
		name string
	}{{seccomp.ArchX86_64, "mkdir"}, {seccomp.ArchX86_64, "mkdirat"}, {seccomp.ArchAARCH64, "mkdirat"}} {
		if got := verdict(t, c, tc.arch, tc.name); got != seccomp.ActErrno(1) {
			t.Errorf("%v %s: %v", tc.arch, tc.name, got)
		}
	}

	if got := verdict(t, c, seccomp.ArchAARCH64, "openat"); got != seccomp.ActAllow {
		t.Errorf("openat: %v", got)
	}

	for name, src := range map[string]string{
		"unknown family": `
  defaultAction: Allow
  rules:
    - syscalls: ["@call:nope"]
      action: Allow
`,
		"matchArgs": `
  defaultAction: Allow
  rules:
    - syscalls: ["@call:mkdir"]
      action: Errno
      argError: EPERM
      matchArgs:
        - index: 1
          op: Equal
          values: [1]
`,
		"group name": `
  defaultAction: Allow
  groups:
    "@call:mine": [read]
  rules:
    - syscalls: [read]
      action: Allow
`,
	} {
		f, err := Parse([]byte(header+src), ParseOptions{})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		diags := f.Validate(Target{})
		if !diags.HasErrors() {
			t.Errorf("%s: accepted", name)
		}

		if name == "matchArgs" && !strings.Contains(diags.Error(), "takes no matchArgs") {
			t.Errorf("matchArgs: %v", diags)
		}
	}
}
