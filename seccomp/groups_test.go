package seccomp_test

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/seccomp"
)

var groupArches = []seccomp.Arch{seccomp.ArchX86_64, seccomp.ArchAARCH64, seccomp.ArchI386}

// sameFilter fails the test unless the two policies compile to filters that
// give every call the same verdict.
func sameFilter(t *testing.T, a, b *seccomp.Policy) {
	t.Helper()

	pa, err := a.Compile()
	if err != nil {
		t.Fatalf("first policy: %v", err)
	}

	pb, err := b.Compile()
	if err != nil {
		t.Fatalf("second policy: %v", err)
	}

	eq, witness, err := seccomp.Equivalent(pa, pb)
	if err != nil {
		t.Fatal(err)
	}

	if !eq {
		t.Fatalf("filters differ, for example on %+v", witness)
	}
}

func explicit(t *testing.T, group string, base seccomp.Rule) []seccomp.Rule {
	t.Helper()

	names, err := seccomp.ExpandGroup(group)
	if err != nil {
		t.Fatal(err)
	}

	rules := make([]seccomp.Rule, len(names))
	for i, n := range names {
		r := base
		r.Syscall = n
		rules[i] = r
	}

	return rules
}

func TestGroupRuleEquivalentToMembers(t *testing.T) {
	for _, a := range groupArches {
		t.Run(a.String(), func(t *testing.T) {
			grouped := &seccomp.Policy{
				DefaultAction: seccomp.ActErrno(1),
				Arches:        []seccomp.Arch{a},
				Rules:         []seccomp.Rule{{Syscall: "@fd", Action: seccomp.ActAllow}},
			}
			listed := &seccomp.Policy{
				DefaultAction: seccomp.ActErrno(1),
				Arches:        []seccomp.Arch{a},
				Rules:         explicit(t, "@fd", seccomp.Rule{Action: seccomp.ActAllow}),
			}

			sameFilter(t, grouped, listed)

			// The group is a real allow list: dup3 exists everywhere, and
			// getpid is not a member.
			for name, want := range map[string]seccomp.Action{"dup3": seccomp.ActAllow, "getpid": seccomp.ActErrno(1)} {
				nr, ok := a.Syscall(name)
				if !ok {
					t.Fatalf("%v has no %s", a, name)
				}

				d := &seccomp.Data{NR: nr, Arch: a.AuditArch()}
				if got := grouped.Evaluate(a, d); got != want {
					t.Errorf("%s on %v = %v, want %v", name, a, got, want)
				}
			}
		})
	}
}

func TestGroupSkipsMembersAnArchLacks(t *testing.T) {
	if _, ok := seccomp.ArchAARCH64.Syscall("dup2"); ok {
		t.Skip("aarch64 has dup2 in this table")
	}

	members, err := seccomp.ExpandGroup("@fd")
	if err != nil || !slices.Contains(members, "dup2") {
		t.Fatalf("@fd = %v, %v: want it to list dup2", members, err)
	}

	p := &seccomp.Policy{
		DefaultAction: seccomp.ActErrno(1),
		Arches:        []seccomp.Arch{seccomp.ArchAARCH64},
		Rules:         []seccomp.Rule{{Syscall: "@fd", Action: seccomp.ActAllow}},
	}

	if _, err := p.CompileWith(seccomp.CompileOptions{UnresolvedSyscalls: seccomp.UnresolvedError}); err != nil {
		t.Fatalf("a group member aarch64 lacks failed the compile: %v", err)
	}

	_, rep, err := p.CompileReport(seccomp.CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}

	if len(rep.Skipped) != 0 {
		t.Errorf("skipped group members are reported: %v", rep.Skipped)
	}
}

func TestGroupWithAllMembersAbsent(t *testing.T) {
	// @ipc-sysv members exist on x86_64; find a group where aarch64 lacks
	// every member instead of assuming one.
	var gone string

	for _, g := range seccomp.Groups() {
		names, _ := seccomp.ExpandGroup(g)
		if !slices.ContainsFunc(names, func(n string) bool { _, ok := seccomp.ArchAARCH64.Syscall(n); return ok }) {
			gone = g

			break
		}
	}

	if gone == "" {
		t.Skip("every built-in group has a member on aarch64")
	}

	p := &seccomp.Policy{DefaultAction: seccomp.ActAllow, Arches: []seccomp.Arch{seccomp.ArchAARCH64}, Rules: []seccomp.Rule{{Syscall: gone, Action: seccomp.ActErrno(1)}}}
	empty := &seccomp.Policy{DefaultAction: seccomp.ActAllow, Arches: []seccomp.Arch{seccomp.ArchAARCH64}}

	sameFilter(t, p, empty)
}

func TestGroupSystemdMatchesParsedUnit(t *testing.T) {
	// deny-privileged.conf is a real fixture of the oracle: a deny list of
	// @privileged. The hand-written policy says the same with a group rule.
	conf, err := os.ReadFile("testdata/systemd/units/deny-privileged.conf")
	if err != nil {
		t.Fatal(err)
	}

	parsed, err := seccomp.ParseSystemd(conf, seccomp.SystemdOptions{})
	if err != nil {
		t.Fatal(err)
	}

	if len(parsed.Rules) == 0 {
		t.Fatal("the unit parsed to no rules")
	}

	written := &seccomp.Policy{
		DefaultAction: parsed.DefaultAction,
		BadArchAction: parsed.BadArchAction,
		Arches:        parsed.Arches,
		Rules:         []seccomp.Rule{{Syscall: "@systemd:privileged", Action: parsed.Rules[0].Action}},
	}

	sameFilter(t, parsed, written)
}

func TestGroupUnresolvedAndIndices(t *testing.T) {
	opts := seccomp.CompileOptions{UnresolvedSyscalls: seccomp.UnresolvedError}
	arches := []seccomp.Arch{seccomp.ArchX86_64, seccomp.ArchAARCH64}

	p := &seccomp.Policy{
		DefaultAction: seccomp.ActErrno(1),
		Arches:        arches,
		Rules: []seccomp.Rule{
			{Syscall: "@fd", Action: seccomp.ActAllow},
			{Syscall: "not_a_syscall", Action: seccomp.ActAllow},
		},
	}

	_, err := p.CompileWith(opts)

	var ue *seccomp.UnresolvedSyscallError
	if !errors.As(err, &ue) || ue.Rule != 1 || ue.Syscall != "not_a_syscall" {
		t.Fatalf("error = %v, want UnresolvedSyscallError for rule 1", err)
	}

	for name, call := range map[string]func() error{
		"EvaluateWith": func() error { _, err := p.EvaluateWith(seccomp.ArchX86_64, &seccomp.Data{}, opts); return err },
		"Evaluator":    func() error { _, err := p.Evaluator(opts); return err },
	} {
		if err := call(); !errors.As(err, &ue) || ue.Rule != 1 {
			t.Errorf("%s: error = %v, want UnresolvedSyscallError for rule 1", name, err)
		}
	}

	p.Rules = p.Rules[:1]
	if _, err := p.CompileWith(opts); err != nil {
		t.Fatalf("the group alone: %v", err)
	}
}

func TestGroupReportAndEvaluatorUseOriginalIndices(t *testing.T) {
	p := &seccomp.Policy{
		DefaultAction: seccomp.ActAllow,
		Arches:        []seccomp.Arch{seccomp.ArchX86_64},
		Rules: []seccomp.Rule{
			{Syscall: "getpid", Action: seccomp.ActAllow},
			{Syscall: "@fd", Action: seccomp.ActAllow},
			{Syscall: "dup", Action: seccomp.ActErrno(1)},
		},
	}

	_, rep, err := p.CompileReport(seccomp.CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}

	dup, _ := seccomp.ArchX86_64.Syscall("dup")

	var found bool

	for _, s := range rep.Shadowed {
		if s.Rule > 2 || s.Other > 2 {
			t.Fatalf("report index outside Policy.Rules: %+v", s)
		}

		if s.Rule == 1 && s.Other == 2 && s.Number == uint32(dup) {
			found = true
		}
	}

	if !found {
		t.Errorf("rule 1 (@fd) is not reported as shadowed by rule 2 for dup: %+v", rep.Shadowed)
	}

	ev, err := p.Evaluator(seccomp.CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}

	dup3, _ := seccomp.ArchX86_64.Syscall("dup3")

	if d := ev.Evaluate(seccomp.ArchX86_64, &seccomp.Data{NR: dup, Arch: seccomp.ArchX86_64.AuditArch()}); d.Rule != 2 || d.Action != seccomp.ActErrno(1) {
		t.Errorf("dup decided by %+v, want rule 2", d)
	}

	if d := ev.Evaluate(seccomp.ArchX86_64, &seccomp.Data{NR: dup3, Arch: seccomp.ArchX86_64.AuditArch()}); d.Rule != 1 || d.Action != seccomp.ActAllow {
		t.Errorf("dup3 decided by %+v, want rule 1", d)
	}
}

func TestGroupValidate(t *testing.T) {
	for _, name := range []string{"@nope", "@systemd:nope", "@", "@systemd:", "fd@"} {
		p := &seccomp.Policy{DefaultAction: seccomp.ActAllow, Arches: []seccomp.Arch{seccomp.ArchX86_64}, Rules: []seccomp.Rule{{Syscall: name, Action: seccomp.ActAllow}}}

		err := p.Validate()
		if name == "fd@" {
			// Not a group: a name that no table has, accepted by Validate.
			if err != nil {
				t.Errorf("Validate(%q) = %v", name, err)
			}

			continue
		}

		if !errors.Is(err, seccomp.ErrUnknownGroup) {
			t.Errorf("Validate(%q) = %v, want ErrUnknownGroup", name, err)
		}

		if _, err := p.Compile(); !errors.Is(err, seccomp.ErrUnknownGroup) {
			t.Errorf("Compile(%q) = %v, want ErrUnknownGroup", name, err)
		}
	}
}

func TestGroupsAndExpandGroup(t *testing.T) {
	groups := seccomp.Groups()
	if len(groups) < 40 || !slices.IsSorted(groups) {
		t.Fatalf("Groups = %v", groups)
	}

	for _, g := range groups {
		if !strings.HasPrefix(g, "@") {
			t.Fatalf("group %q has no @", g)
		}

		names, err := seccomp.ExpandGroup(g)
		if err != nil || len(names) == 0 || !slices.IsSorted(names) {
			t.Errorf("ExpandGroup(%s) = %v, %v", g, names, err)
		}
	}

	sd, err := seccomp.ExpandGroup("@systemd:basic-io")
	if err != nil {
		t.Fatal(err)
	}

	want, _ := seccomp.SystemdGroup(0, "@basic-io")
	if !slices.Equal(sd, want) {
		t.Errorf("@systemd:basic-io = %v, want %v", sd, want)
	}
}

func TestGroupMarshalEmitsMembers(t *testing.T) {
	p := &seccomp.Policy{
		DefaultAction: seccomp.ActErrno(1),
		Arches:        []seccomp.Arch{seccomp.ArchX86_64, seccomp.ArchAARCH64},
		Rules:         []seccomp.Rule{{Syscall: "@fd", Action: seccomp.ActAllow}},
	}

	ociJSON, err := p.MarshalOCI()
	if err != nil {
		t.Fatal(err)
	}

	dockerJSON, err := p.MarshalDocker()
	if err != nil {
		t.Fatal(err)
	}

	for name, data := range map[string][]byte{"OCI": ociJSON, "Docker": dockerJSON} {
		s := string(data)
		if strings.Contains(s, "@fd") || !strings.Contains(s, `"dup3"`) {
			t.Errorf("%s output does not list the members of @fd:\n%s", name, s)
		}
	}

	back, err := seccomp.ParseOCI(ociJSON)
	if err != nil {
		t.Fatal(err)
	}

	sameFilter(t, p, back)

	back, err = seccomp.ParseDocker(dockerJSON, seccomp.DockerOptions{Arch: seccomp.ArchX86_64})
	if err != nil {
		t.Fatal(err)
	}

	sameFilter(t, p, back)
}

func TestGroupMarshalSystemd(t *testing.T) {
	p := &seccomp.Policy{
		DefaultAction: seccomp.ActAllow,
		Arches:        []seccomp.Arch{seccomp.ArchX86_64},
		Rules:         []seccomp.Rule{{Syscall: "@mount", Action: seccomp.ActErrno(1)}},
	}

	unit, err := p.MarshalSystemd(seccomp.SystemdOptions{})
	if err != nil {
		t.Fatal(err)
	}

	back, err := seccomp.ParseSystemd(unit, seccomp.SystemdOptions{})
	if err != nil {
		t.Fatal(err)
	}

	sameFilter(t, p, back)
}

func TestGroupStack(t *testing.T) {
	arches := []seccomp.Arch{seccomp.ArchX86_64, seccomp.ArchAARCH64}
	a := &seccomp.Policy{DefaultAction: seccomp.ActAllow, Arches: arches, Rules: []seccomp.Rule{{Syscall: "@fd", Action: seccomp.ActErrno(1)}}}
	b := &seccomp.Policy{DefaultAction: seccomp.ActAllow, Arches: arches, Rules: explicit(t, "@fd", seccomp.Rule{Action: seccomp.ActErrno(1)})}

	sa, err := seccomp.Stack(a)
	if err != nil {
		t.Fatal(err)
	}

	sb, err := seccomp.Stack(b)
	if err != nil {
		t.Fatal(err)
	}

	sameFilter(t, sa, sb)

	progs, err := seccomp.CompileLayers(seccomp.CompileOptions{}, a, b)
	if err != nil || len(progs) != 2 {
		t.Fatalf("CompileLayers = %d programs, %v", len(progs), err)
	}
}

func TestCallFamilies(t *testing.T) {
	fams := seccomp.Families()
	if len(fams) < 50 || !slices.IsSorted(fams) {
		t.Fatalf("Families = %v", fams)
	}

	for _, f := range fams {
		names, err := seccomp.ExpandGroup(f)
		if err != nil || len(names) < 2 {
			t.Errorf("ExpandGroup(%s) = %v, %v", f, names, err)

			continue
		}

		if !slices.Contains(names, strings.TrimPrefix(f, "@call:")) {
			t.Errorf("%s does not list the call itself: %v", f, names)
		}

		for _, n := range names {
			known := false

			for _, a := range seccomp.Arches() {
				if _, ok := a.Syscall(n); ok {
					known = true
				}
			}

			if !known {
				t.Errorf("%s names %s, which no architecture has", f, n)
			}
		}
	}

	if _, err := seccomp.ExpandGroup("@call:nope"); !errors.Is(err, seccomp.ErrUnknownGroup) {
		t.Errorf("ExpandGroup(@call:nope) = %v", err)
	}
}

func TestCallFamilyReachesEveryForm(t *testing.T) {
	// One name for the call, whatever the architecture calls it.
	for _, tc := range []struct {
		family string
		arch   seccomp.Arch
		hits   []string
	}{
		{"@call:mkdir", seccomp.ArchX86_64, []string{"mkdir", "mkdirat"}},
		{"@call:mkdir", seccomp.ArchAARCH64, []string{"mkdirat"}},
		{"@call:fcntl", seccomp.ArchI386, []string{"fcntl", "fcntl64"}},
		{"@call:fcntl", seccomp.ArchX86_64, []string{"fcntl"}},
	} {
		p := &seccomp.Policy{DefaultAction: seccomp.ActAllow, Arches: []seccomp.Arch{tc.arch}, Rules: []seccomp.Rule{{Syscall: tc.family, Action: seccomp.ActErrno(1)}}}

		for _, n := range tc.hits {
			nr, ok := tc.arch.Syscall(n)
			if !ok {
				t.Fatalf("%v has no %s", tc.arch, n)
			}

			if got := p.Evaluate(tc.arch, &seccomp.Data{NR: nr, Arch: tc.arch.AuditArch()}); got != seccomp.ActErrno(1) {
				t.Errorf("%s on %v: %s = %v", tc.family, tc.arch, n, got)
			}
		}

		explicitPolicy := &seccomp.Policy{DefaultAction: seccomp.ActAllow, Arches: []seccomp.Arch{tc.arch}, Rules: explicit(t, tc.family, seccomp.Rule{Action: seccomp.ActErrno(1)})}
		sameFilter(t, p, explicitPolicy)

		if _, err := p.CompileWith(seccomp.CompileOptions{UnresolvedSyscalls: seccomp.UnresolvedError}); err != nil {
			t.Errorf("%s on %v with UnresolvedError: %v", tc.family, tc.arch, err)
		}
	}
}

func TestCallFamilyTakesNoConditions(t *testing.T) {
	p := &seccomp.Policy{
		DefaultAction: seccomp.ActAllow,
		Arches:        []seccomp.Arch{seccomp.ArchX86_64},
		Rules: []seccomp.Rule{{
			Syscall: "@call:mkdir",
			Action:  seccomp.ActErrno(1),
			Conds:   []seccomp.Cond{{Arg: 1, Op: seccomp.OpEqual, Value: 1}},
		}},
	}

	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "no conditions") {
		t.Fatalf("Validate = %v", err)
	}

	// A purpose group still takes them.
	p.Rules[0].Syscall = "@fd"
	if err := p.Validate(); err != nil {
		t.Fatalf("Validate(@fd with conditions) = %v", err)
	}
}
