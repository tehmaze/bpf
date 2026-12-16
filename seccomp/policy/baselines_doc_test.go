package policy

import (
	"fmt"
	"os"
	"path/filepath"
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

// baselinesDoc renders docs/baselines.md.
func baselinesDoc() (string, error) {
	var b strings.Builder

	b.WriteString(`# Built-in baselines

<!-- Generated from seccomp/policy/groups.yaml and seccomp/policy/builtin/ by
go test ./seccomp/policy -run TestBaselinesDoc -update. Do not edit. -->

Each built-in baseline of the [policy language](policy.md) is listed below with
what it denies, what the denied calls allow an attacker, and the MITRE ATT&CK
techniques, NIST Cybersecurity Framework (CSF) 2.0 subcategories and CIS
Benchmark recommendations that apply. The risk and the references are fields of
the groups and calls in ` + "`seccomp/policy/groups.yaml`" + `; the reason for a
rule is the comment above it in the baseline. [References](#references) gives
the title of every ID.

`)

	groups := map[string]GroupInfo{}
	for _, g := range BuiltinGroups() {
		groups[g.Name] = g
	}

	calls := map[string]SyscallInfo{}
	for _, c := range DocumentedSyscalls() {
		calls[c.Name] = c
	}

	for _, name := range Builtins() {
		if err := baselineSection(&b, name, groups, calls); err != nil {
			return "", err
		}
	}

	referencesSection(&b)

	return b.String(), nil
}

func baselineSection(b *strings.Builder, name string, groups map[string]GroupInfo, calls map[string]SyscallInfo) error {
	f, err := Builtin(name)
	if err != nil {
		return err
	}

	header, comments, err := builtinComments(name)
	if err != nil {
		return err
	}

	spec := f.Documents[0].Spec

	fmt.Fprintf(b, "## %s\n\n", name)

	for _, p := range header {
		fmt.Fprintf(b, "%s\n\n", p)
	}

	if spec.Description != "" {
		fmt.Fprintf(b, "%s\n\n", spec.Description)
	}

	fmt.Fprintf(b, "Default action: %s.\n\n", spec.DefaultAction)
	b.WriteString("### Denied groups and calls\n\n")
	b.WriteString("| Rule | Group or call | What it does | Risk | ATT&CK | CSF 2.0 | CIS | Errno |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|\n")

	var argRules []Rule

	for _, r := range spec.Rules {
		if len(r.MatchArgs) > 0 {
			argRules = append(argRules, r)

			continue
		}

		for _, sel := range r.Syscalls {
			what, th := describeSelector(sel, groups, calls)
			fmt.Fprintf(b, "| %s | `%s` | %s | %s | %s | %s | %s | %s |\n",
				r.Name, sel, cell(what), cell(th.Risk), attackCell(th.Attack), idCell(th.NIST), cisCell(th.CIS), outcome(r))
		}
	}

	b.WriteString("\n### Argument rules\n\n")
	b.WriteString("| Rule | Calls | Denied when | Errno | Architectures | ATT&CK | CSF 2.0 | CIS |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|\n")

	for _, r := range argRules {
		var th Threat

		for _, sel := range r.Syscalls {
			_, t := describeSelector(sel, groups, calls)
			th = mergeThreat(th, t)
		}

		archs := "all"
		if len(r.Architectures) > 0 {
			archs = strings.Join(r.Architectures, ", ")
		}

		fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s | %s | %s |\n",
			r.Name, codeList(r.Syscalls), cell(conditions(r.MatchArgs)), outcome(r), archs,
			attackCell(th.Attack), idCell(th.NIST), cisCell(th.CIS))
	}

	b.WriteString("\n### Why each rule is there\n\n")

	for _, r := range spec.Rules {
		fmt.Fprintf(b, "- `%s` (%s): %s\n", r.Name, outcome(r), comments[r.Name])
	}

	b.WriteString("\n")

	return nil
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

func cell(s string) string {
	if s == "" {
		return "-"
	}

	return strings.ReplaceAll(s, "|", `\|`)
}

// attackURL is the page of a technique on attack.mitre.org: T1055.008 is at
// techniques/T1055/008/.
func attackURL(id string) string {
	return "https://attack.mitre.org/techniques/" + strings.ReplaceAll(id, ".", "/") + "/"
}

func attackCell(refs []Reference) string {
	if len(refs) == 0 {
		return "-"
	}

	out := make([]string, len(refs))
	for i, r := range refs {
		out[i] = fmt.Sprintf("[%s](%s) %s", r.ID, attackURL(r.ID), r.Title)
	}

	return strings.Join(out, "<br>")
}

func idCell(refs []Reference) string {
	if len(refs) == 0 {
		return "-"
	}

	out := make([]string, len(refs))
	for i, r := range refs {
		out[i] = r.ID
	}

	return strings.Join(out, "<br>")
}

func cisCell(refs []Reference) string {
	if len(refs) == 0 {
		return "-"
	}

	out := make([]string, len(refs))
	for i, r := range refs {
		out[i] = r.Source + " " + r.ID
	}

	return strings.Join(out, "<br>")
}

func referencesSection(b *strings.Builder) {
	f := mustGroups()

	b.WriteString(`## References

The tables cite identifiers and titles only.

### MITRE ATT&CK

Enterprise techniques as of ATT&CK v20 (October 2026). © 2026 The MITRE
Corporation. This work is reproduced and distributed with the permission of The
MITRE Corporation.

| ID | Technique |
|---|---|
`)

	for _, id := range sortedKeys(f.References.Attack) {
		fmt.Fprintf(b, "| [%s](%s) | %s |\n", id, attackURL(id), f.References.Attack[id])
	}

	b.WriteString(`
### NIST CSF 2.0

Subcategories of [NIST CSWP 29](https://doi.org/10.6028/NIST.CSWP.29), The NIST
Cybersecurity Framework (CSF) 2.0, February 26, 2024.

| ID | Subcategory |
|---|---|
`)

	for _, id := range sortedKeys(f.References.NIST) {
		fmt.Fprintf(b, "| %s | %s |\n", id, f.References.NIST[id])
	}

	b.WriteString(`
### CIS Benchmarks

Recommendations by benchmark, version, number and title. The benchmark texts are
licensed by the Center for Internet Security and are not reproduced here.

| Benchmark | Version | Number | Title |
|---|---|---|---|
`)

	for _, key := range sortedKeys(f.References.CIS) {
		c := f.References.CIS[key]
		fmt.Fprintf(b, "| %s | %s | %s | %s |\n", c.Benchmark, c.Version, c.ID, c.Title)
	}
}
