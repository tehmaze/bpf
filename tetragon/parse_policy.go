package tetragon

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

var (
	// dns1123Subdomain is the rule ValidateObjectMeta applies to
	// metadata.name (apimachinery NameIsDNSSubdomain), as Tetragon's own
	// copy of it in pkg/tracingpolicy/nok8s.go.
	dns1123Subdomain = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)

	// dns1123Label is the rule for metadata.namespace.
	dns1123Label = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
)

const (
	// maxNameLength is the longest DNS-1123 subdomain.
	maxNameLength = 253

	// maxLabelLength is the longest DNS-1123 label.
	maxLabelLength = 63
)

// unsupportedSpecFields are the spec fields that are read but not evaluated,
// with the phrase for the message.
var unsupportedSpecFields = map[string]string{
	"fentries":        "fentries are",
	"enforcers":       "enforcers are",
	"selectorsMacros": "selectorsMacros are",
	"state":           "state is",
	"nodeSelector":    "nodeSelector is",
	"hostSelector":    "hostSelector is",
}

// document reads one policy document.
func (p *parser) document(root *yaml.Node) *Policy {
	o := p.object(root, "", schemaEnvelope)
	if o == nil {
		return nil
	}

	pol := &Policy{Release: p.release, Pos: p.pos(o.node)}

	p.envelope(o, pol)

	if e, ok := o.get("metadata"); ok && !p.isNull(e.val) {
		p.metadata(e.val, pol)
	} else {
		p.errorf(CodeRequired, o.node, "metadata", "metadata is required")
	}

	if e, ok := o.get("spec"); ok && !p.isNull(e.val) {
		p.spec(e.val, pol)
	} else {
		p.errorf(CodeRequired, o.node, "spec", "spec is required")
	}

	return pol
}

// envelope checks apiVersion and kind.
func (p *parser) envelope(o *object, pol *Policy) {
	if e, ok := o.get("apiVersion"); ok && !p.isNull(e.val) {
		if v, ok := p.str(e.val, "apiVersion"); ok && v != APIVersion {
			p.errorf(CodeEnvelope, p.resolve(e.val), "apiVersion", "apiVersion is %q; Tetragon policies use %q", v, APIVersion)
		}
	} else {
		p.errorf(CodeRequired, o.node, "apiVersion", "apiVersion is required; use %q", APIVersion)
	}

	e, ok := o.get("kind")
	if !ok || p.isNull(e.val) {
		p.errorf(CodeRequired, o.node, "kind", "kind is required: %s or %s", KindTracingPolicy, KindTracingPolicyNamespaced)

		return
	}

	k, ok := p.str(e.val, "kind")
	if !ok {
		return
	}

	switch Kind(k) {
	case KindTracingPolicy, KindTracingPolicyNamespaced:
		pol.Kind = Kind(k)
	default:
		msg := fmt.Sprintf("kind is %q; use %s or %s", k, KindTracingPolicy, KindTracingPolicyNamespaced)

		switch strings.ToLower(k) {
		case "tracingpolicylist", "tracingpolicynamespacedlist", "list":
			msg = fmt.Sprintf("kind is %q; put one policy in each document, separated by ---", k)
		}

		p.errorf(CodeEnvelope, p.resolve(e.val), "kind", "%s", msg)
	}
}

// metadata reads metadata. Fields beyond name, namespace, labels and
// annotations are accepted and ignored.
func (p *parser) metadata(n *yaml.Node, pol *Policy) {
	o := p.object(n, "metadata", schemaMetadata)
	if o == nil {
		return
	}

	for _, e := range o.entries {
		if p.isNull(e.val) {
			continue
		}

		fpath := join("metadata", e.name)

		switch e.name {
		case "name":
			name, ok := p.str(e.val, fpath)
			if !ok {
				continue
			}

			pol.Name = name

			switch {
			case name == "":
				p.errorf(CodeRequired, p.resolve(e.val), fpath, "name is required")
			case len(name) > maxNameLength || !dns1123Subdomain.MatchString(name):
				p.errorf(CodeValue, p.resolve(e.val), fpath,
					"name %q is not a lower case RFC 1123 subdomain (lower case alphanumerics, '-' and '.', starting and ending with an alphanumeric, at most %d characters)", name, maxNameLength)
			}
		case "namespace":
			ns, ok := p.str(e.val, fpath)
			if !ok {
				continue
			}

			if pol.Kind == KindTracingPolicyNamespaced {
				pol.Namespace = ns

				if len(ns) > maxLabelLength || !dns1123Label.MatchString(ns) {
					p.errorf(CodeValue, p.resolve(e.val), fpath, "namespace %q is not a valid RFC 1123 label", ns)
				}
			} else {
				p.warnf(CodeStructure, p.resolve(e.val), fpath, "a TracingPolicy is cluster-wide; metadata.namespace is ignored")
			}
		case "labels":
			pol.Labels = p.stringMap(e.val, fpath)
		case "annotations":
			pol.Annotations = p.stringMap(e.val, fpath)
		}
	}

	if !o.has(p, "name") {
		hint := ""
		if o.has(p, "generateName") {
			hint = "; generateName only works through the Kubernetes API, Tetragon reading a file needs name"
		}

		p.errorf(CodeRequired, o.node, "metadata.name", "name is required%s", hint)
	}

	if pol.Kind == KindTracingPolicyNamespaced && pol.Namespace == "" && !o.has(p, "namespace") {
		p.warnf(CodeRequired, o.node, "metadata.namespace",
			"a TracingPolicyNamespaced needs a namespace: kubectl fills in the current one, but Tetragon reading the file rejects a policy without")
	}
}

// spec reads the policy spec.
func (p *parser) spec(n *yaml.Node, pol *Policy) {
	o := p.object(n, "spec", schemaSpec)
	if o == nil {
		return
	}

	sc := &specCtx{lists: map[string]*List{}}

	// Lists and enforcers come first: hooks refer to them wherever they are
	// written.
	for _, e := range o.entries {
		if p.isNull(e.val) {
			continue
		}

		switch e.name {
		case "lists":
			pol.Spec.Lists = p.lists(e.val, "spec.lists")

			for _, l := range pol.Spec.Lists {
				if _, dup := sc.lists[l.Name]; !dup {
					sc.lists[l.Name] = l
				}
			}
		case "enforcers":
			sc.enforcers = true
		}
	}

	for _, e := range o.entries {
		if p.isNull(e.val) {
			continue
		}

		fpath := join("spec", e.name)

		if what, ok := unsupportedSpecFields[e.name]; ok {
			p.unsupported(p.resolve(e.val), fpath, "%s not supported yet; kprobes, tracepoints, lsmhooks, uprobes and usdts are", what)

			pol.Spec.Unsupported = append(pol.Spec.Unsupported, e.name)

			if e.name == "hostSelector" && pol.Kind == KindTracingPolicyNamespaced {
				p.errorf(CodeStructure, p.resolve(e.val), fpath, "a TracingPolicyNamespaced must not set hostSelector")
			}

			continue
		}

		switch e.name {
		case "kprobes":
			pol.Spec.KProbes = p.hooks(e.val, fpath, HookKprobe, sc)
		case "tracepoints":
			pol.Spec.Tracepoints = p.hooks(e.val, fpath, HookTracepoint, sc)
		case "lsmhooks":
			pol.Spec.LSMHooks = p.hooks(e.val, fpath, HookLSM, sc)
		case "uprobes":
			pol.Spec.UProbes = p.hooks(e.val, fpath, HookUprobe, sc)
			p.userProbesNamespaced(pol, e, fpath)
		case "usdts":
			pol.Spec.USDTs = p.hooks(e.val, fpath, HookUSDT, sc)
			p.userProbesNamespaced(pol, e, fpath)
		case "options":
			pol.Spec.Options = p.options(e.val, fpath)
		case "podSelector":
			pol.Spec.PodSelector = p.labelSelector(e.val, fpath)
		case "containerSelector":
			pol.Spec.ContainerSelector = p.labelSelector(e.val, fpath)
		case "loader":
			if on, ok := p.boolean(e.val, fpath); ok && on {
				p.infof(CodeUnsupported, p.resolve(e.val), fpath, "loader events are not produced from events, so loader: true has no effect here")
			}
		}
	}

	if len(pol.Spec.KProbes)+len(pol.Spec.Tracepoints)+len(pol.Spec.LSMHooks)+len(pol.Spec.UProbes)+len(pol.Spec.USDTs) == 0 && len(pol.Spec.Unsupported) == 0 {
		p.warnf(CodeRequired, o.node, "spec", "the policy has no kprobes, tracepoints, lsmhooks, uprobes or usdts")
	}

}

// userProbesNamespaced reports uprobes or usdts in a TracingPolicyNamespaced.
func (p *parser) userProbesNamespaced(pol *Policy, e entry, path string) {
	if pol.Kind != KindTracingPolicyNamespaced {
		return
	}

	if p.rel == relV170 {
		p.warnf(CodeRelease, p.resolve(e.val), path,
			"a TracingPolicyNamespaced carrying %s loads on Tetragon v1.7.0 but is rejected from v1.7.1 on", e.name)

		return
	}

	p.errorf(CodeRelease, p.resolve(e.val), path,
		"a TracingPolicyNamespaced must not carry %s; Tetragon v1.7.1 and later reject them", e.name)
}

// lists reads spec.lists.
func (p *parser) lists(n *yaml.Node, path string) []*List {
	items, ok := p.sequence(n, path)
	if !ok {
		return nil
	}

	var (
		out  []*List
		seen = map[string]bool{}
	)

	for i, it := range items {
		ipath := at(path, i)

		o := p.object(it, ipath, schemaList)
		if o == nil {
			continue
		}

		l := &List{Pos: p.pos(o.node)}
		good := p.requireFields(o, ipath, "name")

		var patternNode *yaml.Node

		for _, e := range o.entries {
			if p.isNull(e.val) {
				continue
			}

			fpath := join(ipath, e.name)

			switch e.name {
			case "name":
				var ok bool

				l.Name, ok = p.str(e.val, fpath)
				good = good && ok
			case "type":
				var ok bool

				l.Type, ok = p.str(e.val, fpath)
				good = good && ok
			case "values":
				var ok bool

				l.Values, _, ok = p.strings(e.val, fpath)
				good = good && ok
			case "pattern":
				var ok bool

				l.Pattern, ok = p.str(e.val, fpath)
				good = good && ok
				patternNode = e.val
			case "validated":
				l.Validated, _ = p.boolean(e.val, fpath)
			}
		}

		if good && !p.checkList(l, o, ipath, patternNode) {
			good = false
		}

		if l.Name != "" {
			if seen[l.Name] {
				p.warnf(CodeList, o.byName["name"].val, join(ipath, "name"), "list %q is defined more than once; the first definition is used", l.Name)
			}

			seen[l.Name] = true
		}

		if good {
			out = append(out, l)
		}
	}

	return out
}

// listTypes are the values of the list type enum.
var listTypes = []string{"syscalls", "generated_syscalls", "generated_ftrace"}

// checkList applies validateList (sensors/tracing/lists_linux.go).
func (p *parser) checkList(l *List, o *object, path string, patternNode *yaml.Node) bool {
	good := true

	switch l.Type {
	case "", "syscalls":
	case "generated_syscalls", "generated_ftrace":
		if len(l.Values) != 0 {
			p.errorf(CodeList, o.byName["values"].val, join(path, "values"), "generated list %q must not have values", l.Name)

			good = false
		}
	default:
		p.errorf(CodeList, o.byName["type"].val, join(path, "type"), "invalid list type %q; use one of %s", l.Type, strings.Join(listTypes, ", "))

		return false
	}

	if l.Type == "generated_ftrace" {
		if l.Pattern == "" {
			p.errorf(CodeList, o.node, join(path, "pattern"), "generated ftrace list %q must specify a pattern", l.Name)

			good = false
		} else if _, err := regexp.Compile(l.Pattern); err != nil {
			p.errorf(CodeList, p.resolve(patternNode), join(path, "pattern"), "pattern %q is not a valid regular expression: %v", l.Pattern, err)

			good = false
		}
	} else if l.Pattern != "" {
		p.warnf(CodeList, p.resolve(patternNode), join(path, "pattern"), "pattern is only used by generated_ftrace lists")
	}

	if l.Type == "syscalls" {
		for i, v := range l.Values {
			if msg := checkSyscallValue(v); msg != "" {
				p.errorf(CodeList, o.byName["values"].val, at(join(path, "values"), i), "%s", msg)

				good = false
			}
		}
	}

	return good
}

// syscallABIs are the ABI prefixes of a syscalls list value
// (sensors/tracing/syscall_list.go).
var syscallABIs = []string{"x64", "i386", "arm64", "arm32"}

// checkSyscallValue applies parseSyscallValue and Symbol to a member of a
// syscalls list: [abi/]sys_name, with an optional architecture prefix. It
// returns a problem, or "". Whether the system call exists is not checked.
func checkSyscallValue(v string) string {
	parts := strings.Split(v, "/")
	name := parts[0]

	switch len(parts) {
	case 1:
	case 2:
		if !slices.Contains(syscallABIs, parts[0]) {
			return fmt.Sprintf("invalid ABI %q in syscall list element %q; use one of %s", parts[0], v, strings.Join(syscallABIs, ", "))
		}

		name = parts[1]
	default:
		return fmt.Sprintf("invalid syscall value %q", v)
	}

	for _, prefix := range []string{"__x64_", "__arm64_", "__ia32_"} {
		if rest, ok := strings.CutPrefix(name, prefix); ok {
			name = rest

			break
		}
	}

	if !strings.HasPrefix(name, "sys_") {
		return fmt.Sprintf("invalid syscall list element %q: names look like sys_dup", v)
	}

	return ""
}

// options reads spec.options and checks the values of the options Tetragon
// reads. Tetragon ignores the others, so those only warn.
func (p *parser) options(n *yaml.Node, path string) []Option {
	items, ok := p.sequence(n, path)
	if !ok {
		return nil
	}

	var out []Option

	for i, it := range items {
		ipath := at(path, i)

		o := p.object(it, ipath, schemaOption)
		if o == nil {
			continue
		}

		opt := Option{Pos: p.pos(o.node)}
		good := p.requireFields(o, ipath, "name")

		for _, e := range o.entries {
			if p.isNull(e.val) {
				continue
			}

			fpath := join(ipath, e.name)

			switch e.name {
			case "name":
				var ok bool

				opt.Name, ok = p.str(e.val, fpath)
				good = good && ok
			case "value":
				var ok bool

				opt.Value, ok = p.str(e.val, fpath)
				good = good && ok
			}
		}

		if good && !p.checkOption(&opt, o, ipath) {
			good = false
		}

		if good {
			out = append(out, opt)
		}
	}

	return out
}

// checkOption validates one option the way sensors/tracing/options.go does.
func (p *parser) checkOption(opt *Option, o *object, path string) bool {
	var def *optionDef

	for i := range optionDefs {
		if optionDefs[i].name == opt.Name {
			def = &optionDefs[i]

			break
		}
	}

	nameNode := o.byName["name"].val

	if def == nil {
		p.warnf(CodeOption, p.resolve(nameNode), join(path, "name"),
			"unknown option %q: Tetragon ignores it; the options it reads are %s", opt.Name, strings.Join(optionNames(p.rel), ", "))

		return true
	}

	if def.in&p.rel == 0 {
		others := releasesIn(def.in)
		p.warnf(CodeOption, p.resolve(nameNode), join(path, "name"),
			"option %q is new in %s: Tetragon %s ignores it", opt.Name, others[0], p.release)

		return true
	}

	var err string

	switch def.kind {
	case optBool:
		if _, e := strconv.ParseBool(opt.Value); e != nil {
			err = fmt.Sprintf("value %q is not a boolean", opt.Value)
		}
	case optPositive:
		if n, e := strconv.Atoi(opt.Value); e != nil || n <= 0 {
			err = fmt.Sprintf("value %q must be a positive integer", opt.Value)
		}
	case optHeap:
		if n, e := strconv.Atoi(opt.Value); e != nil || n <= 0 || uint64(n) > 1<<32-1 {
			err = fmt.Sprintf("value %q must be an integer from 1 to %d", opt.Value, uint64(1)<<32-1)
		}
	case optOverrideMethod:
		if opt.Value != "fmod-ret" && opt.Value != "override-return" {
			err = fmt.Sprintf("value %q is invalid; use fmod-ret or override-return", opt.Value)
		}
	case optPolicyMode:
		if opt.Value != "enforce" && opt.Value != "monitor" {
			err = fmt.Sprintf("value %q is invalid; use enforce or monitor", opt.Value)
		}
	}

	if err != "" {
		node := nameNode
		if e, ok := o.get("value"); ok {
			node = e.val
		}

		p.errorf(CodeOption, p.resolve(node), join(path, "value"), "option %s: %s", opt.Name, err)

		return false
	}

	return true
}

// optionNames lists the option names a release reads.
func optionNames(rel relMask) []string {
	var names []string

	for _, d := range optionDefs {
		if d.in&rel != 0 {
			names = append(names, d.name)
		}
	}

	return names
}

// labelOperators are the operators of a label requirement.
var labelOperators = []string{"In", "NotIn", "Exists", "DoesNotExist"}

// labelSelector reads podSelector or containerSelector.
func (p *parser) labelSelector(n *yaml.Node, path string) *LabelSelector {
	o := p.optObject(n, path, schemaLabelSelector)
	if o == nil {
		return nil
	}

	ls := &LabelSelector{}

	for _, e := range o.entries {
		if p.isNull(e.val) {
			continue
		}

		fpath := join(path, e.name)

		switch e.name {
		case "matchLabels":
			ls.MatchLabels = p.stringMap(e.val, fpath)
		case "matchExpressions":
			items, ok := p.sequence(e.val, fpath)
			if !ok {
				continue
			}

			for i, it := range items {
				if r, ok := p.labelRequirement(it, at(fpath, i)); ok {
					ls.MatchExpressions = append(ls.MatchExpressions, r)
				}
			}
		}
	}

	return ls
}

func (p *parser) labelRequirement(n *yaml.Node, path string) (LabelRequirement, bool) {
	o := p.object(n, path, schemaLabelRequirement)
	if o == nil {
		return LabelRequirement{}, false
	}

	var r LabelRequirement

	good := p.requireFields(o, path, "key", "operator")

	for _, e := range o.entries {
		if p.isNull(e.val) {
			continue
		}

		fpath := join(path, e.name)

		switch e.name {
		case "key":
			var ok bool

			r.Key, ok = p.str(e.val, fpath)
			good = good && ok
		case "operator":
			var ok bool

			r.Operator, ok = p.str(e.val, fpath)
			good = good && ok

			if ok && !slices.Contains(labelOperators, r.Operator) {
				p.errorf(CodeValue, p.resolve(e.val), fpath, "unknown label operator %q; use one of %s", r.Operator, strings.Join(labelOperators, ", "))

				good = false
			}
		case "values":
			var ok bool

			r.Values, _, ok = p.strings(e.val, fpath)
			good = good && ok
		}
	}

	return r, good
}
