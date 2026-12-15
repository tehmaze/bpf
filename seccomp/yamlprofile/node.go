package yamlprofile

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Error is a decoding error with the place in the document it is about.
// Line and Column are 1-based, as the YAML parser reports them; both are 0
// for an error that belongs to no node, such as a syntax error with no
// position.
type Error struct {
	// Line and Column locate the offending node.
	Line, Column int

	// Path is the dotted path of the field, such as "spec.syscalls[2].action".
	Path string

	// Msg says what is wrong.
	Msg string

	// Err is the underlying error, if any.
	Err error
}

// Error formats the position, the path and the message.
func (e *Error) Error() string {
	var sb strings.Builder
	if e.Line > 0 {
		fmt.Fprintf(&sb, "%d:%d: ", e.Line, e.Column)
	}
	if e.Path != "" {
		sb.WriteString(e.Path)
		sb.WriteString(": ")
	}
	sb.WriteString(e.Msg)
	return sb.String()
}

// Unwrap returns the underlying error.
func (e *Error) Unwrap() error { return e.Err }

// errAt builds an Error for node n at path.
func errAt(n *yaml.Node, path, format string, args ...any) *Error {
	e := &Error{Path: path, Msg: fmt.Sprintf(format, args...)}
	if n != nil {
		e.Line, e.Column = n.Line, n.Column
	}
	return e
}

// wrapAt is errAt for an underlying error, which stays reachable with
// errors.Is and errors.As.
func wrapAt(n *yaml.Node, path string, err error) *Error {
	e := errAt(n, path, "%v", err)
	e.Err = err
	return e
}

// documents parses data into its YAML documents, as nodes with their
// positions. A document with nothing in it (only comments) is skipped.
func documents(data []byte) ([]*yaml.Node, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var docs []*yaml.Node
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return docs, nil
		}
		if err != nil {
			return nil, syntaxError(err)
		}
		if doc.Kind == yaml.DocumentNode && len(doc.Content) > 0 {
			docs = append(docs, doc.Content[0])
		}
	}
}

// syntaxError turns a yaml parse error, "yaml: line 3: did not find ...",
// into an Error with its line.
func syntaxError(err error) error {
	msg := strings.TrimPrefix(err.Error(), "yaml: ")
	e := &Error{Msg: msg, Err: err}
	if rest, ok := strings.CutPrefix(msg, "line "); ok {
		if num, text, ok := strings.Cut(rest, ": "); ok {
			if line, err := strconv.Atoi(num); err == nil {
				e.Line, e.Msg = line, text
			}
		}
	}
	return e
}

// deref follows an alias to the node it stands for.
func deref(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	return n
}

// isNull reports whether n is an empty value (null, ~ or nothing).
func isNull(n *yaml.Node) bool {
	n = deref(n)
	return n == nil || (n.Kind == yaml.ScalarNode && n.Tag == "!!null")
}

// object is a YAML mapping read for a fixed set of keys.
type object struct {
	node   *yaml.Node
	path   string
	fields map[string]*yaml.Node
	keys   map[string]*yaml.Node
}

// newObject reads n as a mapping with the given allowed keys. A key outside
// the set, a duplicate key and a non-scalar key are errors, so a misspelled
// field is not silently ignored.
func newObject(n *yaml.Node, path string, allowed ...string) (*object, error) {
	n = deref(n)
	if n == nil || n.Kind != yaml.MappingNode {
		return nil, errAt(n, path, "expected a mapping")
	}
	o := &object{node: n, path: path, fields: map[string]*yaml.Node{}, keys: map[string]*yaml.Node{}}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := deref(n.Content[i]), n.Content[i+1]
		if k.Kind != yaml.ScalarNode {
			return nil, errAt(k, path, "mapping keys must be scalars")
		}
		if !contains(allowed, k.Value) {
			return nil, errAt(k, join(path, k.Value), "unknown field (known: %s)", strings.Join(allowed, ", "))
		}
		if _, dup := o.fields[k.Value]; dup {
			return nil, errAt(k, join(path, k.Value), "duplicate field")
		}
		o.fields[k.Value] = v
		o.keys[k.Value] = k
	}
	return o, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func join(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

// get returns the value node of key, or nil if it is absent or null.
func (o *object) get(key string) *yaml.Node {
	v := o.fields[key]
	if isNull(v) {
		return nil
	}
	return deref(v)
}

// at is the path of key.
func (o *object) at(key string) string { return join(o.path, key) }

// str reads a scalar field as text; absent gives "".
func (o *object) str(key string) (string, error) {
	v := o.get(key)
	if v == nil {
		return "", nil
	}
	return scalar(v, o.at(key))
}

// scalar reads n as text.
func scalar(n *yaml.Node, path string) (string, error) {
	n = deref(n)
	if n == nil || n.Kind != yaml.ScalarNode {
		return "", errAt(n, path, "expected a scalar")
	}
	return n.Value, nil
}

// uint64 reads a non-negative integer in any Go base-0 form (decimal, 0x,
// 0o, 0b, a leading 0 for octal, with underscores). A quoted number is
// accepted.
func uint64Of(n *yaml.Node, path string) (uint64, error) {
	s, err := scalar(n, path)
	if err != nil {
		return 0, err
	}
	v, perr := strconv.ParseUint(strings.TrimSpace(s), 0, 64)
	if perr != nil {
		if strings.HasPrefix(strings.TrimSpace(s), "-") {
			return 0, errAt(n, path, "%q is negative, expected a non-negative integer", s)
		}
		return 0, errAt(n, path, "%q is not an unsigned 64-bit integer", s)
	}
	return v, nil
}

// uintField reads an optional unsigned field; ok is false if it is absent.
func (o *object) uintField(key string) (v uint64, ok bool, err error) {
	n := o.get(key)
	if n == nil {
		return 0, false, nil
	}
	v, err = uint64Of(n, o.at(key))
	return v, err == nil, err
}

// smallUint is uint64Of limited to max.
func smallUint(n *yaml.Node, path string, max uint64) (uint64, error) {
	v, err := uint64Of(n, path)
	if err != nil {
		return 0, err
	}
	if v > max {
		return 0, errAt(n, path, "%d is out of range 0..%d", v, max)
	}
	return v, nil
}

// list reads an optional sequence field.
func (o *object) list(key string) ([]*yaml.Node, error) {
	n := o.get(key)
	if n == nil {
		return nil, nil
	}
	if n.Kind != yaml.SequenceNode {
		return nil, errAt(n, o.at(key), "expected a list")
	}
	out := make([]*yaml.Node, len(n.Content))
	for i, c := range n.Content {
		out[i] = deref(c)
	}
	return out, nil
}

// strList reads an optional list of scalars. A single scalar stands for a
// list of one.
func (o *object) strList(key string) ([]string, error) {
	n := o.get(key)
	if n == nil {
		return nil, nil
	}
	if n.Kind == yaml.ScalarNode {
		return []string{n.Value}, nil
	}
	items, err := o.list(key)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(items))
	for i, it := range items {
		if out[i], err = scalar(it, fmt.Sprintf("%s[%d]", o.at(key), i)); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// checkInt64 reports whether v fits a signed 64-bit field, as the SPO
// custom resource definition has.
func fitsInt64(v uint64) bool { return v <= math.MaxInt64 }
