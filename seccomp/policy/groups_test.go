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

// TestGroupReferences checks the references of the groups file: every ID
// has a title, and each kind has the shape of its framework.
func TestGroupReferences(t *testing.T) {
	documented := 0

	for _, g := range BuiltinGroups() {
		if g.Documented() {
			documented++
		}

		checkThreat(t, "@"+g.Name, g.Threat)
	}

	for _, c := range DocumentedSyscalls() {
		if !c.Documented() || c.Description == "" {
			t.Errorf("%s: not documented", c.Name)
		}

		names, err := Expand(c.Group)
		if err != nil || !slices.Contains(names, c.Name) {
			t.Errorf("%s: group @%s does not contain it", c.Name, c.Group)
		}

		checkThreat(t, c.Name, c.Threat)
	}

	if documented == 0 || len(DocumentedSyscalls()) == 0 {
		t.Errorf("%d groups and %d calls documented", documented, len(DocumentedSyscalls()))
	}
}

func checkThreat(t *testing.T, what string, th Threat) {
	t.Helper()

	for _, r := range th.Attack {
		if !attackIDRE.MatchString(r.ID) || r.Title == "" || r.Source != "" {
			t.Errorf("%s: ATT&CK %+v", what, r)
		}
	}

	for _, r := range th.NIST {
		if !csfIDRE.MatchString(r.ID) || r.Title == "" || r.Source != "" {
			t.Errorf("%s: CSF %+v", what, r)
		}
	}

	for _, r := range th.CIS {
		if !cisIDRE.MatchString(r.ID) || r.Title == "" || !strings.HasPrefix(r.Source, "CIS ") {
			t.Errorf("%s: CIS %+v", what, r)
		}
	}
}

// TestParseGroupsErrors feeds broken groups files to the loader.
func TestParseGroupsErrors(t *testing.T) {
	const refs = `
references:
  attack: {T1611: Escape to Host}
  nist: {PR.AA-05: Least privilege}
  cis:
    k: {benchmark: CIS X Benchmark, version: v1.0.0, id: "1.2", title: Ensure x}
`
	const group = `
version: 1
groups:
  ns:
    description: Namespaces.
    rationale: Why.
    syscalls: [setns, unshare]
`

	ok := group + `    risk: Escapes.
    attack: [T1611]
    nist: [PR.AA-05]
    cis: [k]
calls:
  setns:
    group: ns
    description: Join.
    risk: Joins.
    nist: [PR.AA-05]
` + refs

	f, err := parseGroups([]byte(ok))
	if err != nil {
		t.Fatal(err)
	}

	if th := f.threat(f.Groups["ns"].threatFields); len(th.CIS) != 1 || th.CIS[0].Source != "CIS X Benchmark v1.0.0" {
		t.Errorf("threat %+v", th)
	}

	for name, data := range map[string]string{
		"syntax":           "version: [",
		"unknown field":    group + "    severity: high\n",
		"bad attack id":    group + strings.Replace(refs, "T1611", "T16", 1),
		"bad csf id":       group + strings.Replace(refs, "PR.AA-05", "PR.AA-5", 1),
		"bad cis version":  group + strings.Replace(refs, "v1.0.0", "1.0", 1),
		"refs, no risk":    group + "    nist: [PR.AA-05]\n" + refs,
		"unknown attack":   group + "    risk: r\n    attack: [T1068]\n" + refs,
		"unknown csf":      group + "    risk: r\n    nist: [DE.CM-01]\n" + refs,
		"unknown cis":      group + "    risk: r\n    cis: [nope]\n" + refs,
		"call wrong group": group + "calls:\n  read:\n    group: ns\n    description: d\n    risk: r\n    nist: [PR.AA-05]\n" + refs,
		"call no refs":     group + "calls:\n  setns:\n    group: ns\n    description: d\n    risk: r\n" + refs,
		"call bad ref":     group + "calls:\n  setns:\n    group: ns\n    description: d\n    risk: r\n    nist: [PR.AA-05]\n    cis: [nope]\n" + refs,
	} {
		if _, err := parseGroups([]byte(data)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
