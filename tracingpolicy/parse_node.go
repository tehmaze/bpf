package tracingpolicy

import (
	"fmt"
	"slices"
	"strconv"

	"go.yaml.in/yaml/v3"
)

// maxAliasDerefs bounds the alias expansions of one document, so a YAML
// "billion laughs" input cannot make the walk exponential.
const maxAliasDerefs = 10000

// parser holds the state of one Parse call.
type parser struct {
	file    string
	release Release
	rel     relMask
	limits  releaseLimits
	allow   bool

	// diags are all diagnostics so far, in the order they were found.
	diags Diagnostics

	// derefs counts alias expansions in the current document.
	derefs int
}

func (p *parser) pos(n *yaml.Node) Pos {
	if n == nil {
		return Pos{File: p.file}
	}

	return Pos{File: p.file, Line: n.Line, Column: n.Column}
}

func (p *parser) report(sev Severity, code string, n *yaml.Node, path, format string, args ...any) {
	p.diags = append(p.diags, Diagnostic{
		Code:     code,
		Severity: sev,
		Pos:      p.pos(n),
		Path:     path,
		Message:  fmt.Sprintf(format, args...),
	})
}

func (p *parser) errorf(code string, n *yaml.Node, path, format string, args ...any) {
	p.report(SeverityError, code, n, path, format, args...)
}

func (p *parser) warnf(code string, n *yaml.Node, path, format string, args ...any) {
	p.report(SeverityWarning, code, n, path, format, args...)
}

func (p *parser) infof(code string, n *yaml.Node, path, format string, args ...any) {
	p.report(SeverityInfo, code, n, path, format, args...)
}

// unsupported reports a part of the policy that is read but not evaluated:
// an error, or a warning with AllowUnsupported.
func (p *parser) unsupported(n *yaml.Node, path, format string, args ...any) {
	sev := SeverityError
	if p.allow {
		sev = SeverityWarning
	}

	p.report(sev, CodeUnsupported, n, path, format, args...)
}

// join appends a field name to a path.
func join(path, name string) string {
	if path == "" {
		return name
	}

	return path + "." + name
}

// at appends an index to a path.
func at(path string, i int) string { return path + "[" + strconv.Itoa(i) + "]" }

// resolve follows aliases. The result is nil when the alias budget is spent.
func (p *parser) resolve(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode {
		p.derefs++
		if p.derefs > maxAliasDerefs {
			return nil
		}

		n = n.Alias
	}

	return n
}

// isNull reports whether n is an absent value: nothing, or a YAML null.
func (p *parser) isNull(n *yaml.Node) bool {
	n = p.resolve(n)

	return n == nil || (n.Kind == yaml.ScalarNode && n.Tag == "!!null")
}

func kindName(n *yaml.Node) string {
	switch n.Kind {
	case yaml.MappingNode:
		return "a mapping"
	case yaml.SequenceNode:
		return "a list"
	case yaml.ScalarNode:
		switch n.Tag {
		case "!!int":
			return "an integer"
		case "!!float":
			return "a number"
		case "!!bool":
			return "a boolean"
		case "!!null":
			return "null"
		}

		return "a string"
	default:
		return "a YAML node of kind " + strconv.Itoa(int(n.Kind))
	}
}

// entry is one key and value of a mapping.
type entry struct {
	name   string
	key    *yaml.Node
	val    *yaml.Node
	merged bool
}

// object is the known fields of a mapping, in document order.
type object struct {
	node    *yaml.Node
	path    string
	entries []entry
	byName  map[string]entry
}

// has reports whether name is present with a value other than null.
func (o *object) has(p *parser, name string) bool {
	e, ok := o.byName[name]

	return ok && !p.isNull(e.val)
}

// get returns the entry called name.
func (o *object) get(name string) (entry, bool) {
	e, ok := o.byName[name]

	return e, ok
}

// mappingEntries lists the entries of a mapping node, merge keys expanded and
// duplicate keys reported. It reports false (after a diagnostic) when n is not
// a mapping.
func (p *parser) mappingEntries(n *yaml.Node, path string) ([]entry, bool) {
	n = p.resolve(n)
	if n == nil {
		p.errorf(CodeStructure, nil, path, "the document uses too many YAML aliases")

		return nil, false
	}

	if n.Kind != yaml.MappingNode {
		p.errorf(CodeStructure, n, path, "expected a mapping, found %s", kindName(n))

		return nil, false
	}

	var (
		out    []entry
		seen   = map[string]bool{}
		merges []*yaml.Node
	)

	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := p.resolve(n.Content[i]), n.Content[i+1]

		if k == nil {
			p.errorf(CodeStructure, n, path, "the document uses too many YAML aliases")

			return out, false
		}

		if k.Kind == yaml.ScalarNode && k.Tag == "!!merge" {
			merges = append(merges, v)

			continue
		}

		if k.Kind != yaml.ScalarNode {
			p.errorf(CodeStructure, k, path, "a mapping key must be a string, found %s", kindName(k))

			continue
		}

		if seen[k.Value] {
			p.errorf(CodeStructure, k, join(path, k.Value), "duplicate key %q", k.Value)

			continue
		}

		seen[k.Value] = true
		out = append(out, entry{name: k.Value, key: k, val: v})
	}

	for _, m := range merges {
		out = p.appendMerged(out, seen, m, path, 0)
	}

	return out, true
}

// appendMerged adds the entries a "<<" key brings in; explicit keys win.
func (p *parser) appendMerged(out []entry, seen map[string]bool, m *yaml.Node, path string, depth int) []entry {
	m = p.resolve(m)
	if m == nil || depth > 8 {
		return out
	}

	switch m.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(m.Content); i += 2 {
			k := p.resolve(m.Content[i])
			if k == nil || k.Kind != yaml.ScalarNode {
				continue
			}

			if k.Tag == "!!merge" {
				out = p.appendMerged(out, seen, m.Content[i+1], path, depth+1)

				continue
			}

			if seen[k.Value] {
				continue
			}

			seen[k.Value] = true
			out = append(out, entry{name: k.Value, key: k, val: m.Content[i+1], merged: true})
		}
	case yaml.SequenceNode:
		for _, c := range m.Content {
			out = p.appendMerged(out, seen, c, path, depth+1)
		}
	default:
		p.errorf(CodeStructure, m, path, "a merge key needs a mapping or a list of mappings")
	}

	return out
}

// object reads n as a mapping of schema s. Unknown fields are reported
// (CodeUnknownField); the known ones are returned in document order. The
// result is nil when n is not a mapping.
func (p *parser) object(n *yaml.Node, path string, s *schema) *object {
	entries, ok := p.mappingEntries(n, path)
	if !ok {
		return nil
	}

	o := &object{node: p.resolve(n), path: path, byName: make(map[string]entry, len(entries))}

	for _, e := range entries {
		in, known := s.byName[e.name]
		if !known || in&p.rel == 0 {
			p.errorf(CodeUnknownField, e.key, join(path, e.name), "%s", unknownFieldMessage(s, e.name, p.release))

			continue
		}

		o.entries = append(o.entries, e)
		o.byName[e.name] = e
	}

	return o
}

// optObject is object for a field that may be null: it returns nil for null
// without a diagnostic.
func (p *parser) optObject(n *yaml.Node, path string, s *schema) *object {
	if p.isNull(n) {
		return nil
	}

	return p.object(n, path, s)
}

// sequence reads n as a list. A null is an empty list.
func (p *parser) sequence(n *yaml.Node, path string) ([]*yaml.Node, bool) {
	n = p.resolve(n)
	if n == nil {
		p.errorf(CodeStructure, nil, path, "the document uses too many YAML aliases")

		return nil, false
	}

	if n.Kind == yaml.ScalarNode && n.Tag == "!!null" {
		return nil, true
	}

	if n.Kind != yaml.SequenceNode {
		p.errorf(CodeStructure, n, path, "expected a list, found %s", kindName(n))

		return nil, false
	}

	return n.Content, true
}

// str reads a string. Tetragon decodes the YAML through JSON, so a number or
// boolean where a string belongs is an error, not a conversion.
func (p *parser) str(n *yaml.Node, path string) (string, bool) {
	n = p.resolve(n)
	if n == nil {
		p.errorf(CodeStructure, nil, path, "the document uses too many YAML aliases")

		return "", false
	}

	if n.Kind != yaml.ScalarNode || (n.Tag != "!!str" && n.Tag != "!!null" && n.Tag != "!!timestamp") {
		hint := ""
		if n.Kind == yaml.ScalarNode {
			hint = fmt.Sprintf("; write %q to make it a string", n.Value)
		}

		p.errorf(CodeStructure, n, path, "expected a string, found %s%s", kindName(n), hint)

		return "", false
	}

	if n.Tag == "!!null" {
		return "", true
	}

	return n.Value, true
}

// boolean reads a boolean.
func (p *parser) boolean(n *yaml.Node, path string) (bool, bool) {
	n = p.resolve(n)
	if n == nil {
		p.errorf(CodeStructure, nil, path, "the document uses too many YAML aliases")

		return false, false
	}

	if n.Kind == yaml.ScalarNode && n.Tag == "!!null" {
		return false, true
	}

	var b bool

	if n.Kind != yaml.ScalarNode || n.Tag != "!!bool" || n.Decode(&b) != nil {
		p.errorf(CodeStructure, n, path, "expected a boolean (true or false), found %s", kindName(n))

		return false, false
	}

	return b, true
}

// integer reads an integer in [lo, hi].
func (p *parser) integer(n *yaml.Node, path string, lo, hi int64) (int64, bool) {
	n = p.resolve(n)
	if n == nil {
		p.errorf(CodeStructure, nil, path, "the document uses too many YAML aliases")

		return 0, false
	}

	if n.Kind == yaml.ScalarNode && n.Tag == "!!null" {
		return 0, true
	}

	var v int64

	if n.Kind != yaml.ScalarNode || n.Tag != "!!int" {
		p.errorf(CodeStructure, n, path, "expected an integer, found %s", kindName(n))

		return 0, false
	}

	if err := n.Decode(&v); err != nil {
		p.errorf(CodeValue, n, path, "%s does not fit a 64-bit integer", n.Value)

		return 0, false
	}

	if v < lo || v > hi {
		p.errorf(CodeValue, n, path, "%d is out of range (%d to %d)", v, lo, hi)

		return 0, false
	}

	return v, true
}

// unsignedInteger reads an unsigned integer up to 64 bits.
func (p *parser) unsignedInteger(n *yaml.Node, path string, bits int) (uint64, bool) {
	n = p.resolve(n)
	if n == nil {
		p.errorf(CodeStructure, nil, path, "the document uses too many YAML aliases")

		return 0, false
	}

	if n.Kind == yaml.ScalarNode && n.Tag == "!!null" {
		return 0, true
	}

	if n.Kind != yaml.ScalarNode || n.Tag != "!!int" {
		p.errorf(CodeStructure, n, path, "expected an integer, found %s", kindName(n))

		return 0, false
	}

	var v uint64

	if err := n.Decode(&v); err != nil {
		p.errorf(CodeValue, n, path, "%s is not an unsigned %d-bit integer", n.Value, bits)

		return 0, false
	}

	if bits < 64 && v >= 1<<bits {
		p.errorf(CodeValue, n, path, "%d is out of range (0 to %d)", v, uint64(1)<<bits-1)

		return 0, false
	}

	return v, true
}

// strings reads a list of strings. It returns the nodes alongside so that
// diagnostics about a value can point at it.
func (p *parser) strings(n *yaml.Node, path string) ([]string, []*yaml.Node, bool) {
	items, ok := p.sequence(n, path)
	if !ok {
		return nil, nil, false
	}

	vals := make([]string, 0, len(items))
	nodes := make([]*yaml.Node, 0, len(items))
	good := true

	for i, it := range items {
		s, ok := p.str(it, at(path, i))
		if !ok {
			good = false

			continue
		}

		vals = append(vals, s)
		nodes = append(nodes, p.resolve(it))
	}

	return vals, nodes, good
}

// stringMap reads a mapping of strings to strings.
func (p *parser) stringMap(n *yaml.Node, path string) map[string]string {
	entries, ok := p.mappingEntries(n, path)
	if !ok {
		return nil
	}

	m := make(map[string]string, len(entries))

	for _, e := range entries {
		v, ok := p.str(e.val, join(path, e.name))
		if ok {
			m[e.name] = v
		}
	}

	return m
}

// sortDiags orders diagnostics by position, keeping the order of those at the
// same place.
func sortDiags(ds Diagnostics) {
	slices.SortStableFunc(ds, func(a, b Diagnostic) int {
		if a.Pos.Line != b.Pos.Line {
			return a.Pos.Line - b.Pos.Line
		}

		return a.Pos.Column - b.Pos.Column
	})
}
