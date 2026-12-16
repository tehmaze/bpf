package policy

import (
	_ "embed"
	"fmt"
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
}

type groupsFile struct {
	Version int `yaml:"version"`
	Groups  map[string]struct {
		Description string   `yaml:"description"`
		Rationale   string   `yaml:"rationale"`
		Syscalls    []string `yaml:"syscalls"`
	} `yaml:"groups"`
}

var loadGroups = sync.OnceValues(func() (*groupsFile, error) {
	var f groupsFile
	if err := yaml.Unmarshal(groupsYAML, &f); err != nil {
		return nil, fmt.Errorf("policy: groups.yaml: %w", err)
	}

	return &f, nil
})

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
