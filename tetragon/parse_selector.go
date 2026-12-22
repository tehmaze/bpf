package tetragon

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// unsupportedSelectorFields are the selector fields that are read (and
// checked against the release) but not evaluated.
var unsupportedSelectorFields = map[string]string{
	"matchData":        "matchData reads the data fields of a hook, which are not supported yet",
	"matchCmdArgs":     "matchCmdArgs is not supported yet",
	"matchCEL":         "matchCEL is not supported yet",
	"matchUserCallers": "matchUserCallers needs the user stack of the event, which is not supported yet",
	"matchStates":      "matchStates is not supported yet",
	"matchWorkloads":   "matchWorkloads is not supported yet",
	"macros":           "selector macros are not supported yet",
}

// selectors reads the selectors of a hook.
func (p *parser) selectors(n *yaml.Node, path string, h *hookCtx) []*Selector {
	items, ok := p.sequence(n, path)
	if !ok {
		return nil
	}

	if len(items) > maxSelectors {
		p.errorf(CodeLimit, p.resolve(n), path, "a hook supports at most %d selectors, found %d", maxSelectors, len(items))
	}

	var out []*Selector

	for i, it := range items {
		if s := p.selector(it, at(path, i), h, i); s != nil {
			out = append(out, s)
		}
	}

	return out
}

func (p *parser) selector(n *yaml.Node, path string, h *hookCtx, index int) *Selector {
	o := p.object(n, path, schemaSelector)
	if o == nil {
		return nil
	}

	s := &Selector{Index: index, Pos: p.pos(o.node)}

	var (
		argFilters  int
		retFilters  int
		hasRetParts bool
	)

	for _, e := range o.entries {
		if p.isNull(e.val) {
			continue
		}

		fpath := join(path, e.name)

		if msg, ok := unsupportedSelectorFields[e.name]; ok {
			p.unsupported(p.resolve(e.val), fpath, "%s", msg)

			s.Unsupported = append(s.Unsupported, e.name)

			continue
		}

		switch e.name {
		case "label":
			s.Label, _ = p.str(e.val, fpath)
		case "matchPIDs":
			s.MatchPIDs = p.pidFilters(e.val, fpath)
		case "matchArgs":
			s.MatchArgs = p.argFilters(e.val, fpath, h, false)
			argFilters += countItems(p, e.val)
		case "matchReturnArgs":
			if h.hook.Kind == HookLSM {
				// Tetragon refuses the policy: an LSM hook has no return probe.
				p.errorf(CodeStructure, p.resolve(e.val), fpath, "matchReturnArgs is not supported on LSM hooks")

				continue
			}

			if h.hook.Kind == HookUSDT {
				p.warnf(CodeStructure, p.resolve(e.val), fpath, "matchReturnArgs is ignored: a USDT probe has no return probe")

				continue
			}

			s.MatchReturnArgs = p.argFilters(e.val, fpath, h, true)
			retFilters = countItems(p, e.val)
			hasRetParts = true
		case "matchBinaries":
			s.MatchBinaries = p.binaryFilters(e.val, fpath, "matchBinaries")
		case "matchParentBinaries":
			s.MatchParentBinaries = p.binaryFilters(e.val, fpath, "matchParentBinaries")
		case "matchNamespaces":
			s.MatchNamespaces = p.namespaceFilters(e.val, fpath)
		case "matchNamespaceChanges":
			s.MatchNamespaceChanges = p.namespaceChangeFilters(e.val, fpath)
		case "matchCapabilities":
			s.MatchCapabilities = p.capabilityFilters(e.val, fpath)
		case "matchCapabilityChanges":
			s.MatchCapabilityChanges = p.capabilityFilters(e.val, fpath)
		case "matchActions":
			s.MatchActions = p.actions(e.val, fpath, h, false)
		case "matchReturnActions":
			s.MatchReturnActions = p.actions(e.val, fpath, h, true)
			hasRetParts = true

			if h.hook.Kind == HookLSM {
				p.warnf(CodeStructure, p.resolve(e.val), fpath, "matchReturnActions is ignored: an LSM hook has no return probe")
			}

			if h.hook.Kind == HookUSDT {
				p.warnf(CodeStructure, p.resolve(e.val), fpath, "matchReturnActions is ignored: a USDT probe has no return probe")
			}
		}
	}

	// matchData and matchCEL share the limit with matchArgs.
	for _, f := range []string{"matchData", "matchCEL"} {
		if e, ok := o.get(f); ok && !p.isNull(e.val) {
			argFilters += countItemsOrOne(p, e.val)
		}
	}

	if argFilters > maxArgFilters {
		p.errorf(CodeLimit, p.resolve(o.byName["matchArgs"].val), join(path, "matchArgs"),
			"a selector supports up to %d argument filters (matchArgs, matchData and matchCEL together), found %d", maxArgFilters, argFilters)
	}

	if retFilters > maxArgFilters {
		p.errorf(CodeLimit, p.resolve(o.byName["matchReturnArgs"].val), join(path, "matchReturnArgs"),
			"a selector supports up to %d return argument filters, found %d", maxArgFilters, retFilters)
	}

	if hasRetParts && !h.hook.Return && (h.hook.Kind == HookKprobe || h.hook.Kind == HookUprobe) {
		p.warnf(CodeArgIndex, o.node, path, "matchReturnArgs and matchReturnActions are only evaluated when the hook has return: true")
	}

	return s
}

// countItems counts the entries of a list node.
func countItems(p *parser, n *yaml.Node) int {
	n = p.resolve(n)
	if n == nil || n.Kind != yaml.SequenceNode {
		return 0
	}

	return len(n.Content)
}

// countItemsOrOne counts a list node, or one for a mapping (matchCEL is a
// mapping).
func countItemsOrOne(p *parser, n *yaml.Node) int {
	n = p.resolve(n)
	if n == nil {
		return 0
	}

	if n.Kind == yaml.SequenceNode {
		return len(n.Content)
	}

	return 1
}

// pidFilters reads matchPIDs.
func (p *parser) pidFilters(n *yaml.Node, path string) []PIDFilter {
	items, ok := p.sequence(n, path)
	if !ok {
		return nil
	}

	var out []PIDFilter

	for i, it := range items {
		ipath := at(path, i)

		o := p.object(it, ipath, schemaPID)
		if o == nil {
			continue
		}

		f := PIDFilter{Pos: p.pos(o.node)}
		good := true

		for _, e := range o.entries {
			if p.isNull(e.val) {
				continue
			}

			fpath := join(ipath, e.name)

			switch e.name {
			case "operator":
				op, written, ok := p.operatorField(e, fpath, opsInNotIn, crdInNotIn)
				f.Operator, f.Written, good = op, written, good && ok
			case "values":
				vals, ok := p.sequence(e.val, fpath)
				good = good && ok

				for j, v := range vals {
					pid, ok := p.integer(v, at(fpath, j), 0, math.MaxUint32)
					if ok {
						f.Values = append(f.Values, uint32(pid))
					}

					good = good && ok
				}

				if len(vals) > maxPIDValues {
					if p.limits.pidValuesFatal {
						p.errorf(CodeLimit, p.resolve(e.val), fpath, "matchPIDs supports up to %d values per filter, found %d", maxPIDValues, len(vals))

						good = false
					} else {
						p.warnf(CodeLimit, p.resolve(e.val), fpath, "only the first %d values are matched by the kernel, found %d", maxPIDValues, len(vals))
					}
				}
			case "isNamespacePID":
				f.IsNamespacePID, _ = p.boolean(e.val, fpath)
			case "followForks":
				f.FollowForks, _ = p.boolean(e.val, fpath)
			}
		}

		good = p.requireFields(o, ipath, "operator", "values") && good

		if good {
			out = append(out, f)
		}
	}

	return out
}

// requireFields reports each of names that is missing; it returns whether
// all are present.
func (p *parser) requireFields(o *object, path string, names ...string) bool {
	good := true

	for _, name := range names {
		if !o.has(p, name) {
			p.errorf(CodeRequired, o.node, join(path, name), "%s is required", name)

			good = false
		}
	}

	return good
}

// binaryFilters reads matchBinaries or matchParentBinaries.
func (p *parser) binaryFilters(n *yaml.Node, path, what string) []BinaryFilter {
	items, ok := p.sequence(n, path)
	if !ok {
		return nil
	}

	if len(items) > 1 {
		p.errorf(CodeLimit, p.resolve(n), path, "%s supports a single filter per selector, found %d", what, len(items))
	}

	var out []BinaryFilter

	for i, it := range items {
		ipath := at(path, i)

		o := p.object(it, ipath, schemaBinary)
		if o == nil {
			continue
		}

		f := BinaryFilter{Pos: p.pos(o.node)}
		good := p.requireFields(o, ipath, "operator", "values")

		var (
			vals  []string
			nodes []*yaml.Node
		)

		for _, e := range o.entries {
			if p.isNull(e.val) {
				continue
			}

			fpath := join(ipath, e.name)

			switch e.name {
			case "operator":
				op, written, ok := p.operatorField(e, fpath, opsBinary, crdBinary)
				f.Operator, f.Written, good = op, written, good && ok
			case "values":
				var ok bool

				vals, nodes, ok = p.strings(e.val, fpath)
				good = good && ok
			case "followChildren":
				f.FollowChildren, _ = p.boolean(e.val, fpath)
			}
		}

		f.Values = vals

		if good {
			good = p.checkBinaryValues(&f, o, ipath, what, vals, nodes)
		}

		if good {
			out = append(out, f)
		}
	}

	return out
}

// checkBinaryValues applies the limits of selectors/kernel.go
// ParseMatchBinary.
func (p *parser) checkBinaryValues(f *BinaryFilter, o *object, path, what string, vals []string, nodes []*yaml.Node) bool {
	good := true
	valPath := join(path, "values")

	where := func(i int) (*yaml.Node, string) {
		if i < len(nodes) {
			return nodes[i], at(valPath, i)
		}

		return o.node, valPath
	}

	if len(vals) == 0 {
		p.warnf(CodeValue, o.byName["values"].val, valPath, "%s without values is ignored", what)

		return true
	}

	if f.FollowChildren && f.Operator != OpIn && f.Operator != OpNotIn {
		p.errorf(CodeOperator, o.byName["operator"].val, join(path, "operator"),
			"followChildren is only implemented for the In and NotIn operators, not %s", f.Written)

		good = false
	}

	for i, v := range vals {
		nd, vp := where(i)

		switch f.Operator {
		case OpIn, OpNotIn:
			if len(v) > maxBinaryPathBytes {
				p.errorf(CodeLimit, nd, vp, "%s path is %d bytes long; Tetragon accepts at most %d", what, len(v), maxBinaryPathBytes)

				good = false
			}
		case OpPrefix, OpNotPrefix:
			if len(v) > maxPrefixLength {
				p.errorf(CodeLimit, nd, vp, "%s prefix is %d bytes long; Tetragon accepts at most %d", what, len(v), maxPrefixLength)

				good = false
			}
		case OpPostfix, OpNotPostfix:
			switch {
			case v == "":
				p.errorf(CodeValue, nd, vp, "%s postfix must not be empty", what)

				good = false
			case len(v) > maxPostfixLength:
				p.errorf(CodeLimit, nd, vp, "%s postfix is %d bytes long; Tetragon accepts at most %d", what, len(v), maxPostfixLength)

				good = false
			}
		}
	}

	return good
}

// namespaceFilters reads matchNamespaces.
func (p *parser) namespaceFilters(n *yaml.Node, path string) []NamespaceFilter {
	items, ok := p.sequence(n, path)
	if !ok {
		return nil
	}

	if len(items) > maxNamespaceFilters {
		p.errorf(CodeLimit, p.resolve(n), path, "matchNamespaces supports up to %d filters, found %d", maxNamespaceFilters, len(items))
	}

	var out []NamespaceFilter

	for i, it := range items {
		ipath := at(path, i)

		o := p.object(it, ipath, schemaNamespace)
		if o == nil {
			continue
		}

		f := NamespaceFilter{Pos: p.pos(o.node)}
		good := p.requireFields(o, ipath, "namespace", "operator", "values")

		for _, e := range o.entries {
			if p.isNull(e.val) {
				continue
			}

			fpath := join(ipath, e.name)

			switch e.name {
			case "namespace":
				ns, ok := p.str(e.val, fpath)
				good = good && ok && p.namespaceType(ns, e.val, fpath)
				f.Namespace = ns
			case "operator":
				op, written, ok := p.operatorField(e, fpath, opsInNotIn, crdInNotIn)
				f.Operator, f.Written, good = op, written, good && ok
			case "values":
				vals, nodes, ok := p.strings(e.val, fpath)
				f.Values, good = vals, good && ok

				if len(vals) > maxNamespaceValues {
					p.errorf(CodeLimit, p.resolve(e.val), fpath, "matchNamespaces supports up to %d values per filter, found %d", maxNamespaceValues, len(vals))

					good = false
				}

				for j, v := range vals {
					if v == "host_ns" {
						continue
					}

					if _, err := strconv.ParseUint(v, 10, 32); err != nil {
						p.errorf(CodeValue, nodes[j], at(fpath, j), "namespace value %q must be a namespace inode number or host_ns", v)

						good = false
					}
				}
			}
		}

		if good {
			out = append(out, f)
		}
	}

	return out
}

// namespaceType checks a namespace type name. Tetragon matches it ignoring
// case; the CRD enum does not.
func (p *parser) namespaceType(ns string, n *yaml.Node, path string) bool {
	canon := foldIndex(nsTypes, ns)
	if canon == "" {
		p.errorf(CodeValue, p.resolve(n), path, "unknown namespace type %q; use one of %s", ns, strings.Join(nsTypes, ", "))

		return false
	}

	if canon != ns {
		p.warnf(CodeValue, p.resolve(n), path, "namespace type %q is accepted by Tetragon's matcher but not by the CRD schema; write %q", ns, canon)
	}

	return true
}

// namespaceChangeFilters reads matchNamespaceChanges.
func (p *parser) namespaceChangeFilters(n *yaml.Node, path string) []ChangesFilter {
	items, ok := p.sequence(n, path)
	if !ok {
		return nil
	}

	if len(items) > 1 {
		p.errorf(CodeLimit, p.resolve(n), path, "matchNamespaceChanges supports a single filter per selector, found %d", len(items))
	}

	var out []ChangesFilter

	for i, it := range items {
		ipath := at(path, i)

		o := p.object(it, ipath, schemaNamespaceChange)
		if o == nil {
			continue
		}

		f := ChangesFilter{Pos: p.pos(o.node)}
		good := p.requireFields(o, ipath, "operator", "values")

		for _, e := range o.entries {
			if p.isNull(e.val) {
				continue
			}

			fpath := join(ipath, e.name)

			switch e.name {
			case "operator":
				op, written, ok := p.operatorField(e, fpath, opsInNotIn, crdInNotIn)
				f.Operator, f.Written, good = op, written, good && ok
			case "values":
				vals, nodes, ok := p.strings(e.val, fpath)
				f.Values, good = vals, good && ok

				for j, v := range vals {
					good = p.namespaceType(v, nodes[j], at(fpath, j)) && good
				}
			}
		}

		if good {
			out = append(out, f)
		}
	}

	return out
}

// capabilityFilters reads matchCapabilities and matchCapabilityChanges.
func (p *parser) capabilityFilters(n *yaml.Node, path string) []CapabilityFilter {
	items, ok := p.sequence(n, path)
	if !ok {
		return nil
	}

	var out []CapabilityFilter

	for i, it := range items {
		ipath := at(path, i)

		o := p.object(it, ipath, schemaCapability)
		if o == nil {
			continue
		}

		// The CRD defaults the type to Effective.
		f := CapabilityFilter{Type: "Effective", Pos: p.pos(o.node)}
		good := p.requireFields(o, ipath, "operator", "values")

		for _, e := range o.entries {
			if p.isNull(e.val) {
				continue
			}

			fpath := join(ipath, e.name)

			switch e.name {
			case "type":
				t, ok := p.str(e.val, fpath)
				good = good && ok

				if ok {
					canon := foldIndex(capTypes, t)

					switch {
					case canon == "":
						p.errorf(CodeValue, p.resolve(e.val), fpath, "unknown capability set %q; use one of %s", t, strings.Join(capTypes, ", "))

						good = false
					case canon != t:
						p.warnf(CodeValue, p.resolve(e.val), fpath, "capability set %q is accepted by Tetragon's matcher but not by the CRD schema; write %q", t, canon)
					}

					f.Type = t
				}
			case "operator":
				op, written, ok := p.operatorField(e, fpath, opsInNotIn, crdInNotIn)
				f.Operator, f.Written, good = op, written, good && ok
			case "isNamespaceCapability":
				f.IsNamespaceCapability, _ = p.boolean(e.val, fpath)
			case "values":
				vals, nodes, ok := p.strings(e.val, fpath)
				f.Values, good = vals, good && ok

				for j, v := range vals {
					// capsStrToUint64 upper-cases and trims before the lookup.
					name := strings.ToUpper(strings.TrimSpace(v))
					if slices.Contains(capabilityNames, name) {
						continue
					}

					msg := fmt.Sprintf("unknown capability %q", v)
					if name == "CAP_DAC_OVERRIDE" {
						msg += "; Tetragon spells it DAC_OVERRIDE"
					} else if near := closest(name, capabilityNames); near != "" {
						msg += fmt.Sprintf("; did you mean %q?", near)
					}

					p.errorf(CodeValue, nodes[j], at(fpath, j), "%s", msg)

					good = false
				}
			}
		}

		if good {
			out = append(out, f)
		}
	}

	return out
}
