package policy

import (
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const baselinesDocPath = "../../docs/baselines.md"

// builtinComments returns the comment block at the top of a built-in
// baseline as paragraphs, and the comment above each rule by rule name, as
// one line of text each.
func builtinComments(name string) (header []string, rules map[string]string, err error) {
	data, err := builtinFS.ReadFile("builtin/" + name + ".yaml")
	if err != nil {
		return nil, nil, err
	}

	var para []string

	for line := range strings.Lines(string(data)) {
		line = strings.TrimRight(line, "\n")
		if !strings.HasPrefix(line, "#") {
			break
		}

		text := strings.TrimSpace(strings.TrimPrefix(line, "#"))
		if text == "" {
			if len(para) > 0 {
				header = append(header, strings.Join(para, " "))
			}

			para = nil

			continue
		}

		para = append(para, text)
	}

	if len(para) > 0 {
		header = append(header, strings.Join(para, " "))
	}

	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, nil, err
	}

	rules = map[string]string{}

	seq := mappingValue(mappingValue(doc.Content[0], "spec"), "rules")
	if seq == nil {
		return header, rules, nil
	}

	for _, r := range seq.Content {
		n := mappingValue(r, "name")
		if n == nil {
			continue
		}

		rules[n.Value] = commentText(r.HeadComment)
	}

	return header, rules, nil
}

func mappingValue(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}

	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}

	return nil
}

func commentText(c string) string {
	var words []string

	for line := range strings.Lines(c) {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "#"))
		if line != "" {
			words = append(words, line)
		}
	}

	return strings.Join(words, " ")
}

// TestBuiltinsDocumented fails when a built-in baseline has a rule without a
// name or a comment, or names a group or a call that groups.yaml does not
// document with a risk and an ATT&CK or CSF reference. A new baseline has to
// document what it denies before it ships.
func TestBuiltinsDocumented(t *testing.T) {
	groups := map[string]GroupInfo{}
	for _, g := range BuiltinGroups() {
		groups[g.Name] = g
	}

	calls := map[string]SyscallInfo{}
	for _, c := range DocumentedSyscalls() {
		calls[c.Name] = c
	}

	for _, name := range Builtins() {
		f, err := Builtin(name)
		if err != nil {
			t.Fatal(err)
		}

		_, comments, err := builtinComments(name)
		if err != nil {
			t.Fatal(err)
		}

		for i, r := range f.Documents[0].Spec.Rules {
			if r.Name == "" {
				t.Errorf("%s: rule %d has no name", name, i)

				continue
			}

			if comments[r.Name] == "" {
				t.Errorf("%s: rule %s has no comment that says why it is there", name, r.Name)
			}

			if r.Action == "Allow" {
				continue
			}

			for _, s := range r.Syscalls {
				if missing := undocumented(s, groups, calls); missing != "" {
					t.Errorf("%s: rule %s: %s", name, r.Name, missing)
				}
			}
		}
	}
}

// undocumented says what a selector lacks, or "" when it is documented.
func undocumented(sel string, groups map[string]GroupInfo, calls map[string]SyscallInfo) string {
	if strings.HasPrefix(sel, "!") {
		return ""
	}

	if g, ok := strings.CutPrefix(sel, "@"); ok {
		info, known := groups[g]
		if !known {
			return sel + " is not a built-in group, and only those are documented"
		}

		if !info.Documented() {
			return sel + " lacks a risk or an ATT&CK or CSF reference in groups.yaml"
		}

		return ""
	}

	if c, ok := calls[sel]; !ok || !c.Documented() {
		return sel + " has no entry with a risk and an ATT&CK or CSF reference under calls in groups.yaml"
	}

	return ""
}

func TestUndocumented(t *testing.T) {
	groups := map[string]GroupInfo{
		"bare": {Name: "bare"},
		"done": {Name: "done", Threat: Threat{Risk: "r", NIST: []Reference{{ID: "PR.AA-05"}}}},
	}
	calls := map[string]SyscallInfo{"setns": {Threat: Threat{Risk: "r", Attack: []Reference{{ID: "T1611"}}}}}

	for sel, want := range map[string]bool{
		"!read":            true,
		"@done":            true,
		"setns":            true,
		"@bare":            false,
		"@systemd:default": false,
		"read":             false,
	} {
		if got := undocumented(sel, groups, calls) == ""; got != want {
			t.Errorf("undocumented(%s): documented %v, want %v", sel, got, want)
		}
	}
}

// TestBaselinesDoc checks that docs/baselines.md is what the groups file and
// the built-in baselines produce. "go test ./seccomp/policy -run
// TestBaselinesDoc -update" rewrites it.
func TestBaselinesDoc(t *testing.T) {
	want, err := baselinesDoc()
	if err != nil {
		t.Fatal(err)
	}

	if *update {
		if err := os.WriteFile(baselinesDocPath, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	got, err := os.ReadFile(filepath.FromSlash(baselinesDocPath))
	if err != nil {
		t.Fatal(err)
	}

	if string(got) != want {
		t.Error("docs/baselines.md is out of date: run go test ./seccomp/policy -run TestBaselinesDoc -update")
	}
}

// baselinesDoc renders docs/baselines.md: a short overview of each built-in
// baseline. The detail lives in groups.yaml and in the comments of the
// baseline, which the page links to.
func baselinesDoc() (string, error) {
	var b strings.Builder

	b.WriteString(`# Built-in baselines

<!-- Generated from seccomp/policy/groups.yaml and seccomp/policy/builtin/ by
go test ./seccomp/policy -run TestBaselinesDoc -update. Do not edit. -->

A built-in baseline is a ready-made policy of the [policy language](policy.md).
This page says what each one is for, which groups it covers and what that
protects against. It does not repeat the detail: the risk of each group, with
its MITRE ATT&CK, NIST Cybersecurity Framework (CSF) 2.0 and CIS references, is
in [seccomp/policy/groups.yaml](../seccomp/policy/groups.yaml), and the reason
for each rule is the comment above it in the baseline's own file under
[seccomp/policy/builtin](../seccomp/policy/builtin).

`)

	for _, name := range Builtins() {
		if err := baselineSection(&b, name); err != nil {
			return "", err
		}
	}

	b.WriteString(`## Sources of the references

- MITRE ATT&CK: Enterprise techniques as of ATT&CK v20 (October 2026). © 2026
  The MITRE Corporation. This work is reproduced and distributed with the
  permission of The MITRE Corporation.
- NIST CSF 2.0: subcategories of [NIST CSWP 29](https://doi.org/10.6028/NIST.CSWP.29),
  The NIST Cybersecurity Framework (CSF) 2.0, February 26, 2024.
- CIS Benchmarks: benchmark, version, number and title only. The benchmark
  texts are licensed by the Center for Internet Security and are not
  reproduced here.
`)

	return b.String(), nil
}

func baselineSection(b *strings.Builder, name string) error {
	f, err := Builtin(name)
	if err != nil {
		return err
	}

	header, _, err := builtinComments(name)
	if err != nil {
		return err
	}

	groups := map[string]GroupInfo{}
	for _, g := range BuiltinGroups() {
		groups[g.Name] = g
	}

	calls := map[string]SyscallInfo{}
	for _, c := range DocumentedSyscalls() {
		calls[c.Name] = c
	}

	spec := f.Documents[0].Spec

	fmt.Fprintf(b, "## %s\n\n", name)

	if len(header) > 0 {
		fmt.Fprintf(b, "%s\n\n", header[0])
	}

	fmt.Fprintf(b, "Default action: %s.\n\n", spec.DefaultAction)
	b.WriteString("### What it covers\n\n")

	var (
		argRules []Rule
		th       Threat
		order    []string
		byErrno  = map[string][]string{}
	)

	for _, r := range spec.Rules {
		if r.Action == "Allow" {
			continue
		}

		for _, sel := range r.Syscalls {
			_, t := describeSelector(sel, groups, calls)
			th = mergeThreat(th, t)
		}

		if len(r.MatchArgs) > 0 {
			argRules = append(argRules, r)

			continue
		}

		o := outcome(r)
		if _, ok := byErrno[o]; !ok {
			order = append(order, o)
		}

		for _, sel := range r.Syscalls {
			byErrno[o] = append(byErrno[o], selectorLink(sel, groups, calls))
		}
	}

	for _, o := range order {
		fmt.Fprintf(b, "- Denied with %s: %s.\n", o, strings.Join(byErrno[o], ", "))
	}

	for _, r := range argRules {
		archs := ""
		if len(r.Architectures) > 0 {
			archs = " on " + strings.Join(r.Architectures, ", ")
		}

		fmt.Fprintf(b, "- %s: %s denied when %s%s; fails with %s.\n",
			r.Name, codeList(r.Syscalls), conditions(r.MatchArgs), archs, outcome(r))
	}

	b.WriteString("\n### What it protects against\n\n")
	b.WriteString("The references of the groups above, without repeats.\n\n")

	b.WriteString("MITRE ATT&CK techniques:\n\n")

	for _, r := range sortedRefs(th.Attack) {
		fmt.Fprintf(b, "- [%s](%s) %s\n", r.ID, attackURL(r.ID), r.Title)
	}

	b.WriteString("\nNIST CSF 2.0 subcategories:\n\n")

	for _, r := range sortedRefs(th.NIST) {
		fmt.Fprintf(b, "- %s: %s\n", r.ID, r.Title)
	}

	if len(th.CIS) > 0 {
		b.WriteString("\nCIS Benchmark recommendations:\n\n")

		for _, r := range sortedRefs(th.CIS) {
			fmt.Fprintf(b, "- %s %s: %s\n", r.Source, r.ID, r.Title)
		}
	}

	for _, p := range header {
		if _, rest, ok := strings.Cut(p, "Running a container"); ok && strings.Contains(p, "to verify") {
			fmt.Fprintf(b, "\nRunning a container%s\n", rest)
		}
	}

	b.WriteString("\n### How to use it\n\n")
	fmt.Fprintf(b, "From the command line: `bpf-seccomp compile -to docker -builtin %s > profile.json`. In Go: `policy.Builtin(%q)`.\n\n", name, name)
	fmt.Fprintf(b, "For the detail, read the comments of [%s.yaml](../seccomp/policy/builtin/%s.yaml), the groups in [groups.yaml](../seccomp/policy/groups.yaml) and [the policy language](policy.md).\n\n", name, name)

	return nil
}

// sortedRefs returns the references in ID order.
func sortedRefs(refs []Reference) []Reference {
	out := slices.Clone(refs)
	slices.SortFunc(out, func(a, b Reference) int {
		return cmp.Or(strings.Compare(a.Source, b.Source), strings.Compare(a.ID, b.ID))
	})

	return out
}

// selectorLink renders a group or a call as code, linked to its line in
// groups.yaml.
func selectorLink(sel string, groups map[string]GroupInfo, calls map[string]SyscallInfo) string {
	section, key := "groups:", strings.TrimPrefix(sel, "@")
	if !strings.HasPrefix(sel, "@") {
		section = "calls:"
	}

	if _, ok := groups[key]; !ok && section == "groups:" {
		return "`" + sel + "`"
	}

	if _, ok := calls[key]; !ok && section == "calls:" {
		return "`" + sel + "`"
	}

	in := false

	n := 0

	for line := range strings.Lines(string(groupsYAML)) {
		n++

		switch {
		case strings.HasPrefix(line, section):
			in = true
		case line != "" && line[0] != ' ' && line[0] != '#' && line[0] != '\n':
			in = false
		case in && strings.HasPrefix(line, "  "+key+":"):
			return fmt.Sprintf("[`%s`](../seccomp/policy/groups.yaml#L%d)", sel, n)
		}
	}

	return "`" + sel + "`"
}

func describeSelector(sel string, groups map[string]GroupInfo, calls map[string]SyscallInfo) (string, Threat) {
	if g, ok := strings.CutPrefix(sel, "@"); ok {
		info := groups[g]

		return info.Description, info.Threat
	}

	c := calls[sel]

	return c.Description, c.Threat
}

// mergeThreat adds the references of b to a, without repeats.
func mergeThreat(a, b Threat) Threat {
	add := func(dst, src []Reference) []Reference {
		for _, r := range src {
			seen := false

			for _, d := range dst {
				if d == r {
					seen = true
				}
			}

			if !seen {
				dst = append(dst, r)
			}
		}

		return dst
	}

	a.Attack = add(a.Attack, b.Attack)
	a.NIST = add(a.NIST, b.NIST)
	a.CIS = add(a.CIS, b.CIS)

	return a
}

func outcome(r Rule) string {
	if r.Action == "Errno" {
		return r.ArgError
	}

	return r.Action
}

func conditions(args []MatchArg) string {
	parts := make([]string, 0, len(args))

	for _, a := range args {
		vals := make([]string, 0, len(a.Values))
		for _, v := range a.Values {
			vals = append(vals, fmt.Sprint(v))
		}

		s := fmt.Sprintf("argument %d %s %s", a.Index, a.Operator, strings.Join(vals, ", "))
		if a.Width != 0 {
			s += fmt.Sprintf(" (%d bits)", a.Width)
		}

		parts = append(parts, s)
	}

	return strings.Join(parts, "; ")
}

func codeList(names []string) string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = "`" + n + "`"
	}

	return strings.Join(out, ", ")
}

// attackURL is the page of a technique on attack.mitre.org: T1055.008 is at
// techniques/T1055/008/.
func attackURL(id string) string {
	return "https://attack.mitre.org/techniques/" + strings.ReplaceAll(id, ".", "/") + "/"
}
