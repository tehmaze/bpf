package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// decoder reads one document from its YAML nodes. It keeps going after a
// problem, so one run reports everything it can.
type decoder struct {
	file  string
	diags *Diagnostics
	pos   map[string]Pos
}

func (d *decoder) posOf(n *yaml.Node) Pos {
	p := Pos{File: d.file}

	if n != nil {
		p.Line, p.Column = n.Line, n.Column
	}

	return p
}

// report adds a finding at node n.
func (d *decoder) report(n *yaml.Node, code, format string, args ...any) {
	*d.diags = append(*d.diags, Diagnostic{
		Pos:      d.posOf(n),
		Severity: SeverityError,
		Code:     code,
		Msg:      fmt.Sprintf(format, args...),
	})
}

// deref follows an alias to the node it stands for.
func deref(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}

	return n
}

func isNull(n *yaml.Node) bool {
	n = deref(n)

	return n == nil || (n.Kind == yaml.ScalarNode && n.Tag == "!!null")
}

func joinPath(path, key string) string {
	if path == "" {
		return key
	}

	return path + "." + key
}

// object is a mapping read for a set of keys.
type object struct {
	d      *decoder
	node   *yaml.Node
	path   string
	fields map[string]*yaml.Node
	keys   map[string]*yaml.Node
}

// mapping reads n as a mapping. A field outside allowed is reported (with
// the hint for a Tetragon spelling) and skipped. It returns nil, after
// reporting it, when n is not a mapping.
func (d *decoder) mapping(n *yaml.Node, path string, allowed ...string) *object {
	n = deref(n)
	if n == nil || n.Kind != yaml.MappingNode {
		d.report(n, CodeStructure, "%s: expected a mapping", pathOrRoot(path))

		return nil
	}

	o := &object{d: d, node: n, path: path, fields: map[string]*yaml.Node{}, keys: map[string]*yaml.Node{}}

	d.pos[path] = d.posOf(n)

	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := deref(n.Content[i]), n.Content[i+1]
		if k.Kind != yaml.ScalarNode {
			d.report(k, CodeStructure, "%s: mapping keys must be scalars", pathOrRoot(path))

			continue
		}

		fieldPath := joinPath(path, k.Value)

		if !contains(allowed, k.Value) {
			if hint, ok := tetragonFields[k.Value]; ok {
				d.report(k, CodeTetragon, "%s: %s", fieldPath, hint)
			} else {
				d.report(k, CodeUnknownField, "%s: unknown field (known: %s)", fieldPath, strings.Join(allowed, ", "))
			}

			continue
		}

		if _, dup := o.fields[k.Value]; dup {
			d.report(k, CodeStructure, "%s: duplicate field", fieldPath)

			continue
		}

		o.fields[k.Value] = v
		o.keys[k.Value] = k
		d.pos[fieldPath] = d.posOf(k)
	}

	return o
}

func pathOrRoot(p string) string {
	if p == "" {
		return "document"
	}

	return p
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}

	return false
}

func (o *object) at(key string) string { return joinPath(o.path, key) }

// get returns the value node of key, or nil if it is absent or null.
func (o *object) get(key string) *yaml.Node {
	v := o.fields[key]
	if isNull(v) {
		return nil
	}

	return deref(v)
}

// str reads a scalar field as text; ok is false when it is absent or not a
// scalar (which is reported).
func (o *object) str(key string) (s string, ok bool) {
	v := o.get(key)
	if v == nil {
		return "", false
	}

	return o.d.scalar(v, o.at(key))
}

// scalar reads n as text.
func (d *decoder) scalar(n *yaml.Node, path string) (string, bool) {
	n = deref(n)
	if n == nil || n.Kind != yaml.ScalarNode {
		d.report(n, CodeStructure, "%s: expected a scalar", path)

		return "", false
	}

	d.pos[path] = d.posOf(n)

	return n.Value, true
}

// boolean reads an optional boolean field.
func (o *object) boolean(key string) bool {
	v := o.get(key)
	if v == nil {
		return false
	}

	s, ok := o.d.scalar(v, o.at(key))
	if !ok {
		return false
	}

	b, err := strconv.ParseBool(s)
	if err != nil || v.Tag != "!!bool" {
		o.d.report(v, CodeStructure, "%s: expected true or false", o.at(key))

		return false
	}

	return b
}

// strList reads an optional list of scalars. Each element's position is
// recorded as path[i].
func (o *object) strList(key string) []string {
	v := o.get(key)
	if v == nil {
		return nil
	}

	return o.d.strings(v, o.at(key))
}

// strOrList reads a string as a list of one, or a list of strings. The
// position of a string is recorded as that of element 0 as well.
func (o *object) strOrList(key string) []string {
	v := o.get(key)
	if v == nil {
		return nil
	}

	if n := deref(v); n != nil && n.Kind == yaml.ScalarNode {
		s, ok := o.str(key)
		if !ok {
			return nil
		}

		o.d.pos[o.at(key)+"[0]"] = o.d.posOf(n)

		return []string{s}
	}

	return o.d.strings(v, o.at(key))
}

func (d *decoder) strings(v *yaml.Node, path string) []string {
	v = deref(v)
	if v.Kind != yaml.SequenceNode {
		d.report(v, CodeStructure, "%s: expected a list", path)

		return nil
	}

	d.pos[path] = d.posOf(v)

	out := make([]string, 0, len(v.Content))

	for i, c := range v.Content {
		s, ok := d.scalar(c, fmt.Sprintf("%s[%d]", path, i))
		if ok {
			out = append(out, s)
		}
	}

	return out
}

// stringMap reads an optional mapping of text to text.
func (o *object) stringMap(key string) map[string]string {
	v := o.get(key)
	if v == nil {
		return nil
	}

	if v.Kind != yaml.MappingNode {
		o.d.report(v, CodeStructure, "%s: expected a mapping", o.at(key))

		return nil
	}

	out := map[string]string{}

	for i := 0; i+1 < len(v.Content); i += 2 {
		k, ok1 := o.d.scalar(v.Content[i], o.at(key))
		val, ok2 := o.d.scalar(v.Content[i+1], joinPath(o.at(key), k))

		if ok1 && ok2 {
			out[k] = val
		}
	}

	return out
}

// documents parses data into its YAML documents.
func documents(data []byte, file string) ([]*yaml.Node, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))

	var docs []*yaml.Node

	for {
		var doc yaml.Node

		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return docs, nil
		}

		if err != nil {
			return nil, syntaxError(err, file)
		}

		if doc.Kind == yaml.DocumentNode && len(doc.Content) > 0 {
			docs = append(docs, doc.Content[0])
		}
	}
}

// syntaxError turns a YAML parse error, "yaml: line 3: did not find ...",
// into a Diagnostics with its line.
func syntaxError(err error, file string) error {
	msg := strings.TrimPrefix(err.Error(), "yaml: ")
	d := Diagnostic{Pos: Pos{File: file}, Severity: SeverityError, Code: CodeStructure, Msg: msg}

	if rest, ok := strings.CutPrefix(msg, "line "); ok {
		if num, text, ok := strings.Cut(rest, ": "); ok {
			if line, err := strconv.Atoi(num); err == nil {
				d.Pos.Line, d.Pos.Column, d.Msg = line, 1, text
			}
		}
	}

	return Diagnostics{d}
}

// sortedKeys returns the keys of m in order.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}

	sort.Strings(keys)

	return keys
}
