package policy

import (
	"fmt"
	"os"
	"strconv"

	"go.yaml.in/yaml/v3"
)

// ParseOptions tunes Parse.
type ParseOptions struct {
	// Filename is the name used in diagnostics.
	Filename string
}

// ParseFile reads and parses the policy file at path.
func ParseFile(path string, opts ParseOptions) (*File, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	if opts.Filename == "" {
		opts.Filename = path
	}

	return Parse(data, opts)
}

// Parse reads the documents of a policy file. It returns an error, a
// Diagnostics, for YAML that does not parse. Everything else it finds
// wrong, such as an unknown field or a value of the wrong type, is recorded
// in File.Diags and the document is read as far as it makes sense, so that
// Validate can report all problems at once.
func Parse(data []byte, opts ParseOptions) (*File, error) {
	nodes, err := documents(data, opts.Filename)
	if err != nil {
		return nil, err
	}

	f := &File{Path: opts.Filename}

	for _, n := range nodes {
		doc := &Document{file: opts.Filename, pos: map[string]Pos{}}
		d := &decoder{file: opts.Filename, diags: &doc.parseDiags, pos: doc.pos}

		d.document(n, doc)

		f.Diags = append(f.Diags, doc.parseDiags...)

		f.Documents = append(f.Documents, doc)
	}

	return f, nil
}

func (d *decoder) document(n *yaml.Node, doc *Document) {
	o := d.mapping(n, "", "apiVersion", "kind", "metadata", "spec")
	if o == nil {
		return
	}

	doc.APIVersion, _ = o.str("apiVersion")
	doc.Kind, _ = o.str("kind")

	if v := o.get("metadata"); v != nil {
		d.metadata(v, doc)
	} else {
		d.report(n, CodeRequired, "metadata: required")
	}

	if v := o.get("spec"); v != nil {
		d.spec(v, doc)
	} else {
		d.report(n, CodeRequired, "spec: required")
	}
}

func (d *decoder) metadata(n *yaml.Node, doc *Document) {
	o := d.mapping(n, "metadata", "name", "labels", "annotations")
	if o == nil {
		return
	}

	doc.Metadata.Name, _ = o.str("name")
	doc.Metadata.Labels = o.stringMap("labels")
	doc.Metadata.Annotations = o.stringMap("annotations")
}

func (d *decoder) spec(n *yaml.Node, doc *Document) {
	o := d.mapping(n, "spec", "description", "extends", "groupVersions", "target", "defaultAction",
		"defaultArgError", "defaultArgMessage", "badArchAction", "unknownSyscallsArgError", "groups", "rules", "runtime")
	if o == nil {
		return
	}

	s := &doc.Spec

	s.Description, _ = o.str("description")
	s.DefaultAction, _ = o.str("defaultAction")
	s.DefaultArgError, _ = o.str("defaultArgError")
	s.DefaultArgMessage, _ = o.str("defaultArgMessage")
	s.BadArchAction, _ = o.str("badArchAction")
	s.UnknownSyscallsArgError, _ = o.str("unknownSyscallsArgError")

	if v := o.get("extends"); v != nil {
		d.extends(v, s)
	}

	if v := o.get("groupVersions"); v != nil {
		if g := d.mapping(v, o.at("groupVersions"), "systemd"); g != nil {
			s.GroupVersions.Systemd, _ = g.str("systemd")
		}
	}

	if v := o.get("target"); v != nil {
		d.target(v, &s.Target, o.at("target"))
	}

	if v := o.get("groups"); v != nil {
		d.groups(v, s, o.at("groups"))
	}

	if v := o.get("runtime"); v != nil {
		if r := d.mapping(v, o.at("runtime"), "flags", "listenerPath", "listenerMetadata"); r != nil {
			s.Runtime.Flags = r.strList("flags")
			s.Runtime.ListenerPath, _ = r.str("listenerPath")
			s.Runtime.ListenerMetadata, _ = r.str("listenerMetadata")
		}
	}

	if v := o.get("rules"); v != nil {
		d.rules(v, s, o.at("rules"))
	}
}

func (d *decoder) extends(n *yaml.Node, s *Spec) {
	if n.Kind != yaml.SequenceNode {
		d.report(n, CodeStructure, "spec.extends: expected a list")

		return
	}

	for i, c := range n.Content {
		path := fmt.Sprintf("spec.extends[%d]", i)

		o := d.mapping(c, path, "builtin", "path", "drop", "digest")
		if o == nil {
			continue
		}

		e := Extends{}
		e.Builtin, _ = o.str("builtin")
		e.Path, _ = o.str("path")
		e.Digest = o.strOrList("digest")
		e.Drop = o.strList("drop")
		s.Extends = append(s.Extends, e)
	}
}

func (d *decoder) target(n *yaml.Node, t *Target, path string) {
	o := d.mapping(n, path, "architectures", "kernel", "profile", "systemd", "actionFallback")
	if o == nil {
		return
	}

	t.Architectures = o.strList("architectures")
	t.Kernel, _ = o.str("kernel")
	t.Profile, _ = o.str("profile")
	t.Systemd, _ = o.str("systemd")
	t.ActionFallback, _ = o.str("actionFallback")
}

func (d *decoder) groups(n *yaml.Node, s *Spec, path string) {
	if n.Kind != yaml.MappingNode {
		d.report(n, CodeStructure, "%s: expected a mapping of @name to a list", path)

		return
	}

	for i := 0; i+1 < len(n.Content); i += 2 {
		k := deref(n.Content[i])

		key, ok := d.scalar(k, joinPath(path, "?"))
		if !ok {
			continue
		}

		gpath := path + "[" + key + "]"
		g := Group{Name: key, pos: d.posOf(k)}
		g.Syscalls = d.strings(n.Content[i+1], gpath)
		d.pos[gpath] = g.pos
		s.Groups = append(s.Groups, g)
	}
}

func (d *decoder) rules(n *yaml.Node, s *Spec, path string) {
	if n.Kind != yaml.SequenceNode {
		d.report(n, CodeStructure, "%s: expected a list", path)

		return
	}

	for i, c := range n.Content {
		rpath := fmt.Sprintf("%s[%d]", path, i)

		o := d.mapping(c, rpath, "name", "syscalls", "matchArgs", "action", "argError", "allowZero",
			"argMessage", "architectures")
		if o == nil {
			continue
		}

		r := Rule{at: rpath, pos: d.posOf(deref(c))}
		r.Name, _ = o.str("name")
		r.Action, _ = o.str("action")
		r.ArgError, _ = o.str("argError")
		r.ArgMessage, _ = o.str("argMessage")
		r.AllowZero = o.boolean("allowZero")
		r.Syscalls = o.strList("syscalls")
		r.Architectures = o.strList("architectures")

		if v := o.get("matchArgs"); v != nil {
			d.matchArgs(v, rpath+".matchArgs", &r)
		}

		s.Rules = append(s.Rules, r)
		d.pos[rpath] = r.pos
	}
}

// matchArgs reads the entries of a rule's matchArgs. What an entry means is
// checked by Validate; here only its shape is.
func (d *decoder) matchArgs(n *yaml.Node, path string, r *Rule) {
	if n.Kind != yaml.SequenceNode {
		d.report(n, CodeStructure, "%s: expected a list", path)

		return
	}

	d.pos[path] = d.posOf(n)

	for i, c := range n.Content {
		epath := fmt.Sprintf("%s[%d]", path, i)

		o := d.mapping(c, epath, "index", "operator", "values", "mask", "width")
		if o == nil {
			continue
		}

		a := MatchArg{at: epath}

		a.Operator, _ = o.str("operator")
		a.Mask, _ = o.str("mask")

		if v := o.get("index"); v != nil {
			if s, ok := d.scalar(v, o.at("index")); ok {
				if n, err := strconv.Atoi(s); err != nil {
					d.report(v, CodeStructure, "%s: expected an integer", o.at("index"))
				} else {
					a.Index, a.hasIndex = n, true
				}
			}
		}

		if v := o.get("width"); v != nil {
			if s, ok := d.scalar(v, o.at("width")); ok {
				if n, err := strconv.Atoi(s); err != nil {
					d.report(v, CodeStructure, "%s: expected an integer", o.at("width"))
				} else {
					a.Width = n
				}
			}
		}

		if v := o.get("values"); v != nil {
			if v.Kind != yaml.SequenceNode {
				d.report(v, CodeStructure, "%s: values is always a list, such as [AF_INET]", o.at("values"))
			} else {
				a.Values = d.strings(v, o.at("values"))
			}
		}

		r.MatchArgs = append(r.MatchArgs, a)
	}
}
