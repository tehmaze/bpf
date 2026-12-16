package policy

import (
	"os"
	"path"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

var (
	attackIDRE   = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)
	csfIDRE      = regexp.MustCompile(`^(GV|ID|PR|DE|RS|RC)\.[A-Z]{2}-\d{2}$`)
	sp80053IDRE  = regexp.MustCompile(`^[A-Z]{2}-\d{1,2}(\(\d{1,2}\))?$`)
	d3fendIDRE   = regexp.MustCompile(`^D3-[A-Z]{2,8}$`)
	relationRE   = regexp.MustCompile(`\((subset of|intersects with|equal to|superset of)\)$`)
	referenceRE  = regexp.MustCompile(`^(ATT&CK|CSF 2\.0|SP 800-53|D3FEND|CIS)\b[^:]*:\s*(.*)$`)
	headerNeeded = []string{
		"ATT&CK Enterprise  v20.1",
		"NIST CSF                 2.0",
		"Rev. 5, release 5.2.0",
		"D3FEND             1.6.0",
		"CIS Benchmarks",
		"MITRE ATT&CK: © 2026 The MITRE Corporation",
		"MITRE D3FEND: © 2025 The MITRE Corporation",
		"works of the US government",
		"are not reproduced",
	}
)

// commentLines returns the lines of a YAML comment block without the "#" and
// the indentation.
func commentLines(c string) []string {
	var lines []string

	for line := range strings.Lines(c) {
		line = strings.TrimRight(strings.TrimSpace(line), "\n")
		line = strings.TrimPrefix(line, "#")
		lines = append(lines, strings.TrimPrefix(line, " "))
	}

	return lines
}

// referenceLists groups the lines of a rule comment into the reference lists
// of each framework, a continuation line having two spaces of indentation,
// and returns the other paragraphs of the comment as well.
func referenceLists(lines []string) (refs map[string]string, prose string) {
	refs = map[string]string{}

	var label string

	var rest []string

	for _, line := range lines {
		if m := referenceRE.FindStringSubmatch(line); m != nil {
			label = m[1]
			refs[label] = m[2]

			continue
		}

		if label != "" && strings.HasPrefix(line, "  ") {
			refs[label] += " " + strings.TrimSpace(line)

			continue
		}

		label = ""

		rest = append(rest, line)
	}

	return refs, strings.Join(rest, "\n")
}

// ruleComments returns the head comment of every rule and of every drop of a
// builtin file, and the head comment of the file. A drop is keyed "drop
// <selector>".
func ruleComments(t *testing.T, name string) (header string, rules map[string]string) {
	t.Helper()

	data, err := builtinFS.ReadFile(path.Join("builtin", name))
	if err != nil {
		t.Fatal(err)
	}

	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}

	root := doc.Content[0]
	header = doc.HeadComment + "\n" + root.HeadComment

	if len(root.Content) > 0 {
		header += "\n" + root.Content[0].HeadComment
	}

	rules = map[string]string{}

	spec := mappingValue(root, "spec")

	if extends := mappingValue(spec, "extends"); extends != nil {
		for _, entry := range extends.Content {
			if drop := mappingValue(entry, "drop"); drop != nil {
				for _, d := range drop.Content {
					rules["drop "+d.Value] = d.HeadComment
				}
			}
		}
	}

	seq := mappingValue(spec, "rules")
	if seq == nil {
		return header, rules
	}

	for _, r := range seq.Content {
		n := mappingValue(r, "name")
		if n == nil {
			t.Errorf("%s: a rule has no name", name)

			continue
		}

		rules[n.Value] = r.HeadComment
	}

	return header, rules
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

// checkRuleComment returns what is wrong with the comment above a rule.
func checkRuleComment(comment string) []string {
	var problems []string

	lines := commentLines(comment)
	if len(strings.TrimSpace(strings.Join(lines, ""))) == 0 {
		return []string{"has no comment"}
	}

	refs, prose := referenceLists(lines)

	if !strings.Contains(prose, "\nRisk: ") && !strings.HasPrefix(prose, "Risk: ") {
		problems = append(problems, "has no risk sentence (a paragraph that starts with \"Risk:\")")
	}

	check := func(label string, re *regexp.Regexp, relation bool) {
		list, ok := refs[label]
		if !ok {
			return
		}

		for entry := range strings.SplitSeq(strings.TrimSuffix(strings.TrimSpace(list), "."), ";") {
			entry = strings.TrimSpace(entry)
			id, title, _ := strings.Cut(entry, " ")

			if !re.MatchString(id) {
				problems = append(problems, label+": "+id+" is not an ID of the framework")

				continue
			}

			if title == "" {
				problems = append(problems, label+": "+id+" has no title")
			}

			if relation && !relationRE.MatchString(entry) {
				problems = append(problems, label+": "+id+" has no relation")
			}
		}
	}

	check("ATT&CK", attackIDRE, false)
	check("CSF 2.0", csfIDRE, true)
	check("SP 800-53", sp80053IDRE, true)
	check("D3FEND", d3fendIDRE, false)

	if refs["ATT&CK"] == "" && refs["CSF 2.0"] == "" {
		problems = append(problems, "names no ATT&CK technique or CSF subcategory")
	}

	if refs["SP 800-53"] == "" {
		problems = append(problems, "names no SP 800-53 control")
	}

	if refs["D3FEND"] == "" {
		problems = append(problems, "names no D3FEND technique")
	}

	return problems
}

// TestBuiltinsDocumented fails when a built-in baseline names no framework
// versions, or has a rule or a drop whose comment lacks a risk sentence or the
// references: an ATT&CK technique or CSF subcategory, an SP 800-53 control and
// a D3FEND technique, each with the ID of its framework. A new baseline has to
// document what it denies before it ships.
func TestBuiltinsDocumented(t *testing.T) {
	entries, err := builtinFS.ReadDir("builtin")
	if err != nil || len(entries) == 0 {
		t.Fatalf("builtin files: %v, %v", len(entries), err)
	}

	for _, e := range entries {
		header, rules := ruleComments(t, e.Name())

		flat := strings.Join(strings.Fields(strings.ReplaceAll(header, "#", "")), " ")
		for _, want := range headerNeeded {
			if !strings.Contains(flat, strings.Join(strings.Fields(want), " ")) {
				t.Errorf("%s: the header does not contain %q", e.Name(), want)
			}
		}

		if len(rules) == 0 {
			t.Errorf("%s: no rules and no drops", e.Name())
		}

		for name, comment := range rules {
			for _, p := range checkRuleComment(comment) {
				t.Errorf("%s: %s %s", e.Name(), ruleLabel(name), p)
			}
		}
	}
}

// ruleLabel names a key of ruleComments in a message.
func ruleLabel(key string) string {
	if strings.HasPrefix(key, "drop ") {
		return key
	}

	return "rule " + key
}

// TestCheckRuleComment checks the checker: a comment without the parts of the
// documentation, or with a wrong ID, is reported.
func TestCheckRuleComment(t *testing.T) {
	const good = `# Denies x.
#
# Risk: it is bad.
#
# ATT&CK (mitigates): T1611 Escape to Host.
# CSF 2.0: PR.AA-05 Least privilege (intersects with).
# SP 800-53: AC-6(10) Prohibit Non-privileged Users from Executing
#   Privileged Functions (subset of).
# D3FEND (implements): D3-SCF System Call Filtering.
# EPERM, as usual.`

	if got := checkRuleComment(good); len(got) != 0 {
		t.Fatalf("good comment: %v", got)
	}

	for name, c := range map[string]string{
		"empty":         "",
		"no risk":       strings.Replace(good, "Risk:", "Why:", 1),
		"bad attack":    strings.Replace(good, "T1611", "T16", 1),
		"bad csf":       strings.Replace(good, "PR.AA-05", "PR.AA-5", 1),
		"bad sp800-53":  strings.Replace(good, "AC-6(10)", "AC6", 1),
		"bad d3fend":    strings.Replace(good, "D3-SCF", "D3F", 1),
		"no relation":   strings.Replace(good, " (intersects with)", "", 1),
		"no sp800-53":   strings.Replace(good, "# SP 800-53:", "# Other:", 1),
		"no d3fend":     strings.Replace(good, "# D3FEND (implements):", "# Other:", 1),
		"no attack/csf": strings.Replace(strings.Replace(good, "# ATT&CK (mitigates):", "# Other:", 1), "# CSF 2.0:", "# Other:", 1),
	} {
		if len(checkRuleComment(c)) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestBaselinesPageNamesBuiltins checks that docs/baselines.md has a section
// and a table row for every built-in baseline.
func TestBaselinesPageNamesBuiltins(t *testing.T) {
	data, err := os.ReadFile("../../docs/baselines.md")
	if err != nil {
		t.Fatal(err)
	}

	page := string(data)

	for _, name := range Builtins() {
		if !strings.Contains(page, "\n## "+name+"\n") {
			t.Errorf("docs/baselines.md has no section for %s", name)
		}

		if !strings.Contains(page, "| [`"+name+"`](#"+name+") |") {
			t.Errorf("docs/baselines.md has no table row for %s", name)
		}
	}
}
