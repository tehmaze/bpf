package policy

import (
	"bytes"
	_ "embed"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"sync"

	"go.yaml.in/yaml/v3"
)

//go:embed groups.yaml
var groupsYAML []byte

// GroupInfo describes a built-in group.
type GroupInfo struct {
	// Name is the name without the "@".
	Name string

	// Description says what the group is.
	Description string

	// Rationale says why these calls belong together.
	Rationale string

	// Syscalls are the members as written in the data file: system call
	// names, and groups as @name. Use Expand for the names the group stands
	// for.
	Syscalls []string

	// Threat says what the calls allow an attacker and which framework
	// entries apply. It is set for every group that a built-in baseline
	// denies or restricts.
	Threat
}

// SyscallInfo describes a system call that a built-in baseline names on its
// own, outside a group: denied outright or restricted by an argument rule.
type SyscallInfo struct {
	// Name is the system call.
	Name string

	// Group is the built-in group the call belongs to, without the "@".
	Group string

	// Description says what the call does.
	Description string

	// Threat says what the call allows an attacker and which framework
	// entries apply.
	Threat
}

// Threat is what a group or a call allows an attacker or a bug, with the
// entries of security frameworks that apply.
type Threat struct {
	// Risk says, in plain words, what a compromised process or a bug can do
	// with the calls.
	Risk string

	// Attack are MITRE ATT&CK Enterprise techniques, such as T1611 Escape to
	// Host.
	Attack []Reference

	// NIST are subcategories of the NIST Cybersecurity Framework 2.0, such
	// as PR.AA-05.
	NIST []Reference

	// CIS are recommendations of CIS Benchmarks.
	CIS []Reference
}

// Documented reports whether t has a risk and at least one ATT&CK or CSF
// reference, which every group or call a built-in baseline denies has.
func (t Threat) Documented() bool {
	return t.Risk != "" && len(t.Attack)+len(t.NIST) > 0
}

// Reference is one entry of a security framework.
type Reference struct {
	// ID is the identifier in the framework: a technique such as T1055.008,
	// a subcategory such as PR.AA-05 or a recommendation number such as
	// 1.5.7.
	ID string

	// Title is the name of the technique, the text of the subcategory or
	// the title of the recommendation.
	Title string

	// Source is the document of a CIS recommendation, benchmark and
	// version, such as "CIS Red Hat Enterprise Linux 10 Benchmark v1.0.1".
	// It is empty for ATT&CK and CSF.
	Source string
}

var (
	attackIDRE = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)
	csfIDRE    = regexp.MustCompile(`^(GV|ID|PR|DE|RS|RC)\.[A-Z]{2}-\d{2}$`)
	cisIDRE    = regexp.MustCompile(`^\d+(\.\d+)*$`)
	cisVerRE   = regexp.MustCompile(`^v\d+\.\d+\.\d+$`)
)

type threatFields struct {
	Risk   string   `yaml:"risk"`
	Attack []string `yaml:"attack"`
	NIST   []string `yaml:"nist"`
	CIS    []string `yaml:"cis"`
}

type cisEntry struct {
	Benchmark string `yaml:"benchmark"`
	Version   string `yaml:"version"`
	ID        string `yaml:"id"`
	Title     string `yaml:"title"`
}

type groupsFile struct {
	Version int `yaml:"version"`
	Groups  map[string]struct {
		Description  string   `yaml:"description"`
		Rationale    string   `yaml:"rationale"`
		Syscalls     []string `yaml:"syscalls"`
		threatFields `yaml:",inline"`
	} `yaml:"groups"`
	Calls map[string]struct {
		Group        string `yaml:"group"`
		Description  string `yaml:"description"`
		threatFields `yaml:",inline"`
	} `yaml:"calls"`
	References struct {
		Attack map[string]string   `yaml:"attack"`
		NIST   map[string]string   `yaml:"nist"`
		CIS    map[string]cisEntry `yaml:"cis"`
	} `yaml:"references"`
}

var loadGroups = sync.OnceValues(func() (*groupsFile, error) {
	return parseGroups(groupsYAML)
})

// parseGroups decodes and checks a groups file. Unknown fields are errors,
// as in a policy.
func parseGroups(data []byte) (*groupsFile, error) {
	var f groupsFile

	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("policy: groups.yaml: %w", err)
	}

	if err := f.check(); err != nil {
		return nil, fmt.Errorf("policy: groups.yaml: %w", err)
	}

	return &f, nil
}

// check validates the reference fields: every ID has the shape of its
// framework and a title in the references section, and every call names a
// group that has it.
func (f *groupsFile) check() error {
	for id, title := range f.References.Attack {
		if !attackIDRE.MatchString(id) || title == "" {
			return fmt.Errorf("references.attack: %q: want an ID such as T1611 or T1055.008 and a title", id)
		}
	}

	for id, text := range f.References.NIST {
		if !csfIDRE.MatchString(id) || text == "" {
			return fmt.Errorf("references.nist: %q: want a CSF 2.0 subcategory such as PR.AA-05 and its text", id)
		}
	}

	for key, c := range f.References.CIS {
		if c.Benchmark == "" || c.Title == "" || !cisIDRE.MatchString(c.ID) || !cisVerRE.MatchString(c.Version) {
			return fmt.Errorf("references.cis: %s: want a benchmark, a version such as v1.0.1, a number such as 1.5.7 and a title", key)
		}
	}

	for _, name := range sortedKeys(f.Groups) {
		if err := f.checkThreat("@"+name, f.Groups[name].threatFields); err != nil {
			return err
		}
	}

	for _, name := range sortedKeys(f.Calls) {
		c := f.Calls[name]

		g, ok := f.Groups[c.Group]
		if !ok || !slices.Contains(g.Syscalls, name) {
			return fmt.Errorf("calls.%s: group %q does not list the call", name, c.Group)
		}

		if c.Description == "" || !c.Documented() {
			return fmt.Errorf("calls.%s: needs a description, a risk and an ATT&CK or CSF reference", name)
		}

		if err := f.checkThreat(name, c.threatFields); err != nil {
			return err
		}
	}

	return nil
}

func (t threatFields) Documented() bool {
	return t.Risk != "" && len(t.Attack)+len(t.NIST) > 0
}

func (f *groupsFile) checkThreat(what string, t threatFields) error {
	if t.Risk == "" && len(t.Attack)+len(t.NIST)+len(t.CIS) > 0 {
		return fmt.Errorf("%s: references without a risk", what)
	}

	for _, id := range t.Attack {
		if _, ok := f.References.Attack[id]; !ok {
			return fmt.Errorf("%s: ATT&CK %q is not in references.attack", what, id)
		}
	}

	for _, id := range t.NIST {
		if _, ok := f.References.NIST[id]; !ok {
			return fmt.Errorf("%s: CSF %q is not in references.nist", what, id)
		}
	}

	for _, key := range t.CIS {
		if _, ok := f.References.CIS[key]; !ok {
			return fmt.Errorf("%s: CIS %q is not in references.cis", what, key)
		}
	}

	return nil
}

// threat resolves the IDs of t into references.
func (f *groupsFile) threat(t threatFields) Threat {
	out := Threat{Risk: t.Risk}

	for _, id := range t.Attack {
		out.Attack = append(out.Attack, Reference{ID: id, Title: f.References.Attack[id]})
	}

	for _, id := range t.NIST {
		out.NIST = append(out.NIST, Reference{ID: id, Title: f.References.NIST[id]})
	}

	for _, key := range t.CIS {
		c := f.References.CIS[key]
		out.CIS = append(out.CIS, Reference{ID: c.ID, Title: c.Title, Source: c.Benchmark + " " + c.Version})
	}

	return out
}

func mustGroups() *groupsFile {
	f, err := loadGroups()
	if err != nil {
		panic(err)
	}

	return f
}

// GroupsVersion is the version of the built-in group data file. It is
// bumped when a group is removed or renamed.
func GroupsVersion() int { return mustGroups().Version }

// BuiltinGroups returns the built-in groups in name order.
func BuiltinGroups() []GroupInfo {
	f := mustGroups()
	out := make([]GroupInfo, 0, len(f.Groups))

	for _, name := range sortedKeys(f.Groups) {
		g := f.Groups[name]
		out = append(out, GroupInfo{
			Name:        name,
			Description: g.Description,
			Rationale:   g.Rationale,
			Syscalls:    slices.Clone(g.Syscalls),
			Threat:      f.threat(g.threatFields),
		})
	}

	return out
}

// DocumentedSyscalls returns, in name order, the system calls that a
// built-in baseline names on their own, with what they allow an attacker.
func DocumentedSyscalls() []SyscallInfo {
	f := mustGroups()
	out := make([]SyscallInfo, 0, len(f.Calls))

	for _, name := range sortedKeys(f.Calls) {
		c := f.Calls[name]
		out = append(out, SyscallInfo{
			Name:        name,
			Group:       c.Group,
			Description: c.Description,
			Threat:      f.threat(c.threatFields),
		})
	}

	return out
}

func builtinGroupNames() []string {
	return sortedKeys(mustGroups().Groups)
}

func builtinGroup(name string) ([]string, bool) {
	g, ok := mustGroups().Groups[name]

	return g.Syscalls, ok
}

// Expand returns the system call names that the built-in group stands for,
// sorted, with nested groups expanded. Names an architecture does not have
// are included: they are skipped there when the group is used.
func Expand(group string) ([]string, error) {
	e := &expander{}

	set, ok := e.group(group)
	if !ok {
		return nil, fmt.Errorf("policy: unknown group @%s", group)
	}

	names := make([]string, 0, len(set))
	for n := range set {
		names = append(names, n)
	}

	sort.Strings(names)

	return names, nil
}
