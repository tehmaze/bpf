package tracingpolicy

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// fixtureReader collects the diagnostics of one fixture file.
type fixtureReader struct {
	file  string
	diags Diagnostics
}

func (r *fixtureReader) report(n *yaml.Node, code, path, format string, args ...any) {
	d := Diagnostic{
		Code:     code,
		Severity: SeverityError,
		Pos:      Pos{File: r.file},
		Path:     path,
		Message:  fmt.Sprintf(format, args...),
	}

	if n != nil {
		d.Pos.Line, d.Pos.Column = n.Line, n.Column
	}

	r.diags = append(r.diags, d)
}

// resolve follows aliases.
func resolve(n *yaml.Node) *yaml.Node {
	for i := 0; n != nil && n.Kind == yaml.AliasNode && i < 64; i++ {
		n = n.Alias
	}

	return n
}

func joinPath(path, key string) string {
	if path == "" {
		return key
	}

	return path + "." + key
}

func indexPath(path string, i int) string {
	return fmt.Sprintf("%s[%d]", path, i)
}

// fixtureMap is a mapping node whose keys are checked against a list of
// allowed ones.
type fixtureMap struct {
	r      *fixtureReader
	node   *yaml.Node
	path   string
	fields map[string]*yaml.Node
}

// mapping checks that n is a mapping with only the allowed keys and no
// repeated key, and returns nil after reporting when it is not. A "<<"
// merge key is expanded: its keys apply where the mapping has no key of
// its own.
func (r *fixtureReader) mapping(n *yaml.Node, path string, allowed ...string) *fixtureMap {
	n = resolve(n)
	if n == nil || n.Kind != yaml.MappingNode {
		r.report(n, CodeStructure, path, "expected a mapping")

		return nil
	}

	m := &fixtureMap{r: r, node: n, path: path, fields: map[string]*yaml.Node{}}

	var merged []*yaml.Node

	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if k.Kind != yaml.ScalarNode {
			r.report(k, CodeStructure, path, "mapping keys must be plain strings")

			continue
		}

		if k.Value == "<<" {
			merged = append(merged, v)

			continue
		}

		if _, dup := m.fields[k.Value]; dup {
			r.report(k, CodeStructure, joinPath(path, k.Value), "key %q is repeated", k.Value)

			continue
		}

		if !slices.Contains(allowed, k.Value) {
			r.report(k, CodeStructure, joinPath(path, k.Value), "unknown field%s", suggest(k.Value, allowed))

			continue
		}

		m.fields[k.Value] = v
	}

	for _, v := range merged {
		v = resolve(v)
		if v == nil || v.Kind != yaml.MappingNode {
			r.report(v, CodeStructure, path, "a merge key needs a mapping")

			continue
		}

		for i := 0; i+1 < len(v.Content); i += 2 {
			k := v.Content[i]
			if _, ok := m.fields[k.Value]; !ok && slices.Contains(allowed, k.Value) {
				m.fields[k.Value] = v.Content[i+1]
			}
		}
	}

	return m
}

// suggest names the allowed key closest to a misspelt one.
func suggest(key string, allowed []string) string {
	best, bestDist := "", 3

	for _, a := range allowed {
		if d := editDistance(key, a); d < bestDist {
			best, bestDist = a, d
		}
	}

	if best == "" {
		sorted := append([]string(nil), allowed...)
		sort.Strings(sorted)

		return "; the fields are " + strings.Join(sorted, ", ")
	}

	return fmt.Sprintf("; did you mean %q?", best)
}

func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}

	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i

		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}

			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}

		prev = cur
	}

	return prev[len(b)]
}

func (m *fixtureMap) has(key string) bool {
	_, ok := m.fields[key]

	return ok
}

func (m *fixtureMap) pathOf(key string) string { return joinPath(m.path, key) }

func (m *fixtureMap) scalar(key string) (*yaml.Node, bool) {
	n, ok := m.fields[key]
	if !ok {
		return nil, false
	}

	n = resolve(n)
	if n == nil || n.Kind != yaml.ScalarNode {
		m.r.report(n, CodeStructure, m.pathOf(key), "expected a scalar")

		return nil, false
	}

	return n, true
}

func (m *fixtureMap) str(key string) (string, bool) {
	n, ok := m.scalar(key)
	if !ok {
		return "", false
	}

	return n.Value, true
}

func (m *fixtureMap) boolean(key string) (bool, bool) {
	n, ok := m.scalar(key)
	if !ok {
		return false, false
	}

	switch strings.ToLower(n.Value) {
	case "true":
		return true, true
	case "false":
		return false, true
	}

	m.r.report(n, CodeStructure, m.pathOf(key), "expected true or false, got %q", n.Value)

	return false, false
}

func (m *fixtureMap) uint(key string, bits int) (uint64, bool) {
	n, ok := m.scalar(key)
	if !ok {
		return 0, false
	}

	return m.r.parseUint(n, m.pathOf(key), bits)
}

func (r *fixtureReader) parseUint(n *yaml.Node, path string, bits int) (uint64, bool) {
	v, err := strconv.ParseUint(strings.ReplaceAll(n.Value, "_", ""), 0, bits)
	if err != nil {
		r.report(n, CodeValue, path, "%q is not an unsigned %d-bit integer", n.Value, bits)

		return 0, false
	}

	return v, true
}

func (r *fixtureReader) parseInt(n *yaml.Node, path string) (int64, bool) {
	v, err := strconv.ParseInt(strings.ReplaceAll(n.Value, "_", ""), 0, 64)
	if err != nil {
		r.report(n, CodeValue, path, "%q is not an integer", n.Value)

		return 0, false
	}

	return v, true
}

func (m *fixtureMap) int(key string) (int64, bool) {
	n, ok := m.scalar(key)
	if !ok {
		return 0, false
	}

	return m.r.parseInt(n, m.pathOf(key))
}

// strList reads a sequence of strings (or one string).
func (m *fixtureMap) strList(key string) ([]string, bool) {
	n, ok := m.fields[key]
	if !ok {
		return nil, false
	}

	return m.r.stringList(n, m.pathOf(key))
}

func (r *fixtureReader) stringList(n *yaml.Node, path string) ([]string, bool) {
	n = resolve(n)
	if n == nil {
		return nil, false
	}

	if n.Kind == yaml.ScalarNode {
		return []string{n.Value}, true
	}

	if n.Kind != yaml.SequenceNode {
		r.report(n, CodeStructure, path, "expected a list of strings")

		return nil, false
	}

	out := make([]string, 0, len(n.Content))
	ok := true

	for i, e := range n.Content {
		e = resolve(e)
		if e == nil || e.Kind != yaml.ScalarNode {
			r.report(e, CodeStructure, indexPath(path, i), "expected a string")

			ok = false

			continue
		}

		out = append(out, e.Value)
	}

	return out, ok
}

// port reads a 16-bit port.
func (m *fixtureMap) port(key string) (uint32, bool) {
	v, ok := m.uint(key, 16)

	return uint32(v), ok //nolint:gosec // limited to 16 bits above.
}
