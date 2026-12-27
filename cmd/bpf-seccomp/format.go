package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// The formatter works on the source lines: the YAML nodes say where each key
// and item is, and the lines move and shift as they are, so that comments,
// blank lines and the spelling of every value stay.

// keyOrder is the canonical order of the keys of the mappings of a policy,
// by the path of the mapping. "[]" stands for an item of a list.
var keyOrder = map[string][]string{
	"":                    {"apiVersion", "kind", "metadata", "spec"},
	".metadata":           {"name", "labels", "annotations"},
	".spec":               {"description", "extends", "groupVersions", "target", "defaultAction", "defaultArgError", "defaultArgMessage", "badArchAction", "unknownSyscallsArgError", "groups", "rules", "runtime"},
	".spec.extends[]":     {"builtin", "path", "drop", "digest"},
	".spec.target":        {"architectures", "kernel", "profile", "systemd", "actionFallback"},
	".spec.rules[]":       {"name", "syscalls", "matchArgs", "action", "argError", "allowZero", "argMessage", "architectures"},
	".spec.runtime":       {"flags", "listenerPath", "listenerMetadata"},
	matchArgsPath:         {"index", "operator", "values", "mask", "width"},
	".spec.groupVersions": {"systemd"},
}

const matchArgsPath = ".spec.rules[].matchArgs[]"

// errUnsafe is the failure of the formatter to keep the meaning of a file,
// which it then leaves alone.
var errUnsafe = errors.New("cannot format this file without changing it")

// formatPolicy returns src with the keys of each mapping in canonical order
// and an indentation of two spaces. Flow collections are left as written.
func formatPolicy(src []byte) ([]byte, error) {
	docs, err := yamlDocuments(src)
	if err != nil {
		return nil, err
	}

	if len(docs) == 0 {
		return src, nil
	}

	text := strings.ReplaceAll(string(src), "\r\n", "\n")
	f := &formatter{lines: strings.Split(strings.TrimSuffix(text, "\n"), "\n")}

	var out []string

	done := 0

	for _, doc := range docs {
		root := doc.Content[0]
		if !isBlock(root) || root.Line-1 >= len(f.lines) || isMarker(f.lines[root.Line-1]) {
			continue
		}

		end := root.Line
		for end < len(f.lines) && !isMarker(f.lines[end]) {
			end++
		}

		f.reorder = !hasAlias(doc)
		out = append(out, f.lines[done:root.Line-1]...)
		out = append(out, f.block(root, block{end: end, path: ""})...)
		done = end
	}

	out = append(out, f.lines[done:]...)
	res := []byte(strings.Join(out, "\n") + "\n")

	if err := sameDocuments(src, res); err != nil {
		return nil, err
	}

	return res, nil
}

func yamlDocuments(src []byte) ([]*yaml.Node, error) {
	dec := yaml.NewDecoder(bytes.NewReader(src))

	var out []*yaml.Node

	for {
		var n yaml.Node

		err := dec.Decode(&n)
		if errors.Is(err, io.EOF) {
			return out, nil
		}

		if err != nil {
			return nil, err
		}

		if n.Kind == yaml.DocumentNode && len(n.Content) > 0 {
			out = append(out, &n)
		}
	}
}

func isMarker(line string) bool {
	for _, m := range []string{"---", "..."} {
		if rest, ok := strings.CutPrefix(line, m); ok && (rest == "" || rest[0] == ' ' || rest[0] == '\t') {
			return true
		}
	}

	return false
}

func isBlock(n *yaml.Node) bool {
	return (n.Kind == yaml.MappingNode || n.Kind == yaml.SequenceNode) && n.Style&yaml.FlowStyle == 0 && len(n.Content) > 0
}

func hasAlias(n *yaml.Node) bool {
	return n.Kind == yaml.AliasNode || slices.ContainsFunc(n.Content, hasAlias)
}

type formatter struct {
	lines   []string
	reorder bool
}

// block is where a block collection goes: its source ends before line end,
// and it is written at column indent, after prefix on its first line.
type block struct {
	end    int
	indent int
	prefix string
	path   string

	// lead are the comment lines above the first key of a mapping.
	lead []string
}

func (f *formatter) block(n *yaml.Node, b block) []string {
	if n.Kind == yaml.MappingNode {
		return f.mapping(n, b)
	}

	return f.sequence(n, b)
}

func spaces(n int) string { return strings.Repeat(" ", max(n, 0)) }

func indentOf(line string) int { return len(line) - len(strings.TrimLeft(line, " ")) }

func isBlank(line string) bool { return strings.TrimSpace(line) == "" }

// isTrivia reports whether the line is blank or a comment at column col or
// left of it.
func (f *formatter) isTrivia(i, col int) bool {
	l := f.lines[i]

	return isBlank(l) || (strings.HasPrefix(strings.TrimLeft(l, " \t"), "#") && indentOf(l) <= col)
}

// triviaStart is the first of the trivia lines right above line, after line
// after.
func (f *formatter) triviaStart(line, after, col int) int {
	for line-1 > after && f.isTrivia(line-1, col) {
		line--
	}

	return line
}

// shift moves lines by delta columns.
func shift(lines []string, delta int) []string {
	out := make([]string, len(lines))

	for i, l := range lines {
		switch {
		case delta == 0 || l == "":
			out[i] = l
		case delta > 0:
			if isBlank(l) && indentOf(l) == 0 {
				out[i] = l
			} else {
				out[i] = spaces(delta) + l
			}
		default:
			out[i] = l[min(-delta, indentOf(l)):]
		}
	}

	return out
}

// comments writes trivia at column indent.
func comments(lines []string, indent int) []string {
	out := make([]string, len(lines))

	for i, l := range lines {
		if !isBlank(l) {
			out[i] = spaces(indent) + strings.TrimLeft(l, " \t")
		}
	}

	return out
}

// tail writes the trivia after the last entry of a collection at column col.
func tail(lines []string, col, indent int) []string {
	out := make([]string, len(lines))

	for i, l := range lines {
		switch {
		case isBlank(l):
		case indentOf(l) >= col:
			out[i] = shift([]string{l}, indent-col)[0]
		default:
			out[i] = spaces(indent) + strings.TrimLeft(l, " ")
		}
	}

	return out
}

// splitLead cuts trivia into what stays where it is, up to the last blank
// line, and the comments that belong to the entry below.
func splitLead(lead []string) (stays, moves []string) {
	for i := len(lead) - 1; i >= 0; i-- {
		if isBlank(lead[i]) {
			return lead[:i+1], lead[i+1:]
		}
	}

	return nil, lead
}

// byteCol is the byte offset of the 1-based column col of a node.
func byteCol(line string, col int) int {
	n := 1
	for i := range line {
		if n == col {
			return i
		}

		n++
	}

	return len(line)
}

type formatEntry struct {
	key     string
	stays   []string
	moves   []string
	content string
	rest    []string
}

func (f *formatter) mapping(n *yaml.Node, b block) []string {
	count := len(n.Content) / 2
	first := n.Content[0]
	col := byteCol(f.lines[first.Line-1], first.Column)

	starts := make([]int, count+1) // the start of the trivia of each entry

	for i := 1; i < count; i++ {
		k := n.Content[2*i]
		starts[i] = f.triviaStart(k.Line-1, n.Content[2*i-2].Line-1, col)
	}

	starts[count] = f.triviaStart(b.end, n.Content[2*count-2].Line-1, col)

	entries := make([]formatEntry, count)

	for i := range entries {
		key, value := n.Content[2*i], n.Content[2*i+1]
		line := key.Line - 1
		e := &entries[i]
		e.key = key.Value
		e.content = f.lines[line][min(col, len(f.lines[line])):]

		lead := b.lead
		if i > 0 {
			lead = f.lines[starts[i]:line]
		}

		stays, moves := splitLead(lead)
		e.stays, e.moves = comments(stays, b.indent), comments(moves, b.indent)
		e.rest = f.value(value, line, starts[i+1], col, b.indent, b.path+"."+key.Value)
	}

	order := make([]int, count)
	for i := range order {
		order[i] = i
	}

	if f.reorder {
		rank := ranker(b.path)

		slices.SortStableFunc(order, func(i, j int) int { return rank(entries[i].key) - rank(entries[j].key) })
	}

	var out []string

	for slot, i := range order {
		prefix := spaces(b.indent)
		if slot == 0 {
			prefix = b.prefix
		}

		out = append(out, entries[slot].stays...)
		out = append(out, entries[i].moves...)
		out = append(out, prefix+entries[i].content)
		out = append(out, entries[i].rest...)
	}

	return append(out, tail(f.lines[starts[count]:b.end], col, b.indent)...)
}

// ranker returns the place of a key in the mapping at path: unknown keys
// come after the known ones.
func ranker(path string) func(string) int {
	known := keyOrder[path]

	return func(key string) int {
		if i := slices.Index(known, key); i >= 0 {
			return i
		}

		return len(known)
	}
}

// value writes the lines after the key at line of a mapping entry.
func (f *formatter) value(v *yaml.Node, line, end, col, indent int, path string) []string {
	start := v.Line - 1

	if isBlock(v) && start > line && f.onlyTrivia(line+1, start) {
		child := indent + 2
		b := block{end: end, indent: child, prefix: spaces(child), path: path}
		lead := f.lines[line+1 : start]

		if v.Kind == yaml.MappingNode {
			b.lead = lead

			return f.mapping(v, b)
		}

		return append(comments(lead, child), f.sequence(v, b)...)
	}

	return shift(f.lines[line+1:end], indent-col)
}

func (f *formatter) onlyTrivia(from, to int) bool {
	for i := from; i < to; i++ {
		if !f.isTrivia(i, len(f.lines[i])) {
			return false
		}
	}

	return true
}

func (f *formatter) sequence(n *yaml.Node, b block) []string {
	count := len(n.Content)
	firstLine := n.Line - 1
	col := byteCol(f.lines[firstLine], n.Column)

	dashes := make([]int, count)
	dashes[0] = firstLine

	for i := 1; i < count; i++ {
		l := n.Content[i].Line - 1
		for l > dashes[i-1]+1 && (indentOf(f.lines[l]) != col || !strings.HasPrefix(f.lines[l][col:], "-")) {
			l--
		}

		dashes[i] = l
	}

	starts := make([]int, count+1)
	starts[0] = firstLine

	for i := 1; i < count; i++ {
		starts[i] = f.triviaStart(dashes[i], dashes[i-1], col)
	}

	starts[count] = f.triviaStart(b.end, dashes[count-1], col)

	var out []string

	for i, item := range n.Content {
		prefix := spaces(b.indent)
		if i == 0 {
			prefix = b.prefix
		} else {
			out = append(out, comments(f.lines[starts[i]:dashes[i]], b.indent)...)
		}

		out = append(out, f.item(item, dashes[i], starts[i+1], col, b.indent, prefix, b.path+"[]")...)
	}

	return append(out, tail(f.lines[starts[count]:b.end], col, b.indent)...)
}

// item writes a list item whose dash is at column col of line dash.
func (f *formatter) item(v *yaml.Node, dash, end, col, indent int, prefix, path string) []string {
	line := f.lines[dash]
	rest := strings.TrimLeft(line[col+1:], " ")
	child := indent + 2

	if rest == "" || strings.HasPrefix(rest, "#") {
		head := strings.TrimRight(prefix+"- "+rest, " ")
		start := v.Line - 1

		if isBlock(v) && start > dash && f.onlyTrivia(dash+1, start) {
			b := block{end: end, indent: child, prefix: spaces(child), path: path}
			out := append([]string{head}, comments(f.lines[dash+1:start], child)...)

			return append(out, f.block(v, b)...)
		}

		return append([]string{head}, shift(f.lines[dash+1:end], indent-col)...)
	}

	source := len(line) - len(rest) // the column of the content

	if isBlock(v) && v.Line-1 == dash && byteCol(line, v.Column) == source {
		return f.block(v, block{end: end, indent: child, prefix: prefix + "- ", path: path})
	}

	return append([]string{prefix + "- " + rest}, shift(f.lines[dash+1:end], child-source)...)
}

// sameDocuments checks that b says what a says, apart from the order of
// keys, and has the same comments and blank lines.
func sameDocuments(a, b []byte) error {
	x, err := yamlDocuments(a)
	if err != nil {
		return err
	}

	y, err := yamlDocuments(b)
	if err != nil || len(x) != len(y) {
		return errUnsafe
	}

	for i := range x {
		if !sameNode(x[i], y[i], "", !hasAlias(x[i])) {
			return errUnsafe
		}
	}

	if !slices.Equal(commentLines(a), commentLines(b)) {
		return fmt.Errorf("%w: a comment would be lost", errUnsafe)
	}

	return nil
}

func commentLines(src []byte) []string {
	var out []string

	for _, l := range strings.Split(strings.TrimRight(string(src), "\r\n"), "\n") {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			out = append(out, t)
		}
	}

	slices.Sort(out)

	return out
}

func sameNode(a, b *yaml.Node, path string, reorder bool) bool {
	if a.Kind == yaml.DocumentNode {
		return b.Kind == a.Kind && len(a.Content) == len(b.Content) && sameNode(a.Content[0], b.Content[0], path, reorder)
	}

	if a.Kind != b.Kind || a.Tag != b.Tag || a.Value != b.Value || a.Style != b.Style || a.Anchor != b.Anchor || len(a.Content) != len(b.Content) {
		return false
	}

	switch a.Kind {
	case yaml.SequenceNode:
		for i := range a.Content {
			if !sameNode(a.Content[i], b.Content[i], path+"[]", reorder) {
				return false
			}
		}
	case yaml.MappingNode:
		order := make([]int, len(a.Content)/2)
		for i := range order {
			order[i] = i
		}

		// A flow mapping keeps its order.
		if reorder && a.Style&yaml.FlowStyle == 0 {
			rank := ranker(path)

			slices.SortStableFunc(order, func(i, j int) int { return rank(a.Content[2*i].Value) - rank(a.Content[2*j].Value) })
		}

		for slot, i := range order {
			key := a.Content[2*i].Value
			if !sameNode(a.Content[2*i], b.Content[2*slot], path, reorder) || !sameNode(a.Content[2*i+1], b.Content[2*slot+1], path+"."+key, reorder) {
				return false
			}
		}
	}

	return true
}
