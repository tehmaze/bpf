package policy

import (
	"embed"
	"fmt"
	"path"
	"sort"
	"strings"
)

//go:embed builtin/*.yaml
var builtinFS embed.FS

// BuiltinPrefix starts the file name that diagnostics use for a built-in
// policy, such as "builtin:internet-facing-daemon".
const BuiltinPrefix = "builtin:"

// Builtins lists the names of the shipped baselines.
func Builtins() []string {
	entries, err := builtinFS.ReadDir("builtin")
	if err != nil {
		return nil
	}

	var names []string
	for _, e := range entries {
		names = append(names, strings.TrimSuffix(e.Name(), ".yaml"))
	}

	sort.Strings(names)

	return names
}

// Builtin returns a shipped baseline, such as "internet-facing-daemon". The
// content of a baseline may change between releases while the language is
// v1alpha1; each change is listed in the changelog.
func Builtin(name string) (*File, error) {
	data, err := builtinFS.ReadFile(path.Join("builtin", name+".yaml"))
	if err != nil {
		return nil, fmt.Errorf("policy: unknown baseline %q (known: %s)", name, strings.Join(Builtins(), ", "))
	}

	return Parse(data, ParseOptions{Filename: BuiltinPrefix + name})
}
