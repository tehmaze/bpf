package tetragon

import (
	"encoding/base64"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

var (
	processKeys = []string{
		"use", "binary", "arguments", "cwd", "pid", "tid", "nspid", "uid",
		"exec_id", "parent_exec_id", "caps", "ns", "exec_caps", "exec_ns", "pod", "pod_namespace",
	}

	namespaceTypes = []string{
		"mnt", "pid", "net", "uts", "ipc", "cgroup", "user", "time",
		"pid_for_children", "time_for_children",
	}

	eventKeys = []string{
		"name", "kprobe", "tracepoint", "lsm", "uprobe", "symbol", "usdt", "probe", "process", "parent", "ancestors",
		"args", "return", "time", "expect",
	}

	argKeys = []string{
		"label", "int", "uint", "size", "long", "string", "bytes", "base64",
		"file", "path", "sock", "skb", "sockaddr", "caps", "capability", "other",
	}

	expectKeys = []string{
		"selector", "actions", "posted", "killed", "errno", "policy",
		"message", "tags",
	}

	actionNames = []ActionName{
		ActionPost, ActionNoPost, ActionSigkill, ActionSignal, ActionOverride,
		ActionGetURL, ActionDNSLookup, ActionTrackSock, ActionUntrackSock,
		ActionNotifyEnforcer, ActionCleanupEnforcerNotification, ActionSet,
		ActionUpdateState, ActionFollowFd, ActionUnfollowFd, ActionCopyFd,
	}
)

// document reads one TracingEvents document into the set.
func (r *fixtureReader) document(root *yaml.Node, set *EventSet) {
	m := r.mapping(root, "", "apiVersion", "kind", "metadata", "processes", "events")
	if m == nil {
		return
	}

	if v, ok := m.str("apiVersion"); !ok && !m.has("apiVersion") {
		r.report(root, CodeEnvelope, "apiVersion", "missing apiVersion, want %s", FixtureAPIVersion)
	} else if ok && v != FixtureAPIVersion {
		r.report(m.fields["apiVersion"], CodeEnvelope, "apiVersion", "apiVersion is %q, want %s", v, FixtureAPIVersion)
	}

	if v, ok := m.str("kind"); !ok && !m.has("kind") {
		r.report(root, CodeEnvelope, "kind", "missing kind, want %s", FixtureKind)
	} else if ok && v != FixtureKind {
		r.report(m.fields["kind"], CodeEnvelope, "kind", "kind is %q, want %s", v, FixtureKind)
	}

	if n, ok := m.fields["metadata"]; ok {
		if md := r.mapping(n, "metadata", "name"); md != nil {
			md.str("name")
		}
	}

	named := map[string]*Process{}

	if n, ok := m.fields["processes"]; ok {
		r.namedProcesses(n, named, set)
	}

	if n, ok := m.fields["events"]; ok {
		n = resolve(n)
		if n == nil || n.Kind != yaml.SequenceNode {
			r.report(n, CodeStructure, "events", "expected a list of events")

			return
		}

		for i, e := range n.Content {
			if ev := r.event(e, indexPath("events", i), named); ev != nil {
				set.Events = append(set.Events, ev)
			}
		}
	}
}

func (r *fixtureReader) namedProcesses(n *yaml.Node, named map[string]*Process, set *EventSet) {
	n = resolve(n)
	if n == nil || n.Kind != yaml.MappingNode {
		r.report(n, CodeStructure, "processes", "expected a mapping of process names to processes")

		return
	}

	for i := 0; i+1 < len(n.Content); i += 2 {
		name := n.Content[i].Value
		path := joinPath("processes", name)

		if _, dup := named[name]; dup {
			r.report(n.Content[i], CodeStructure, path, "process %q is defined twice", name)

			continue
		}

		if p := r.process(n.Content[i+1], path, named, false); p != nil {
			named[name] = p
			if p.ExecID != "" {
				cp := *p
				set.Processes[p.ExecID] = &cp
			}
		}
	}
}

// process reads a process: the name of a named one, or a mapping. A mapping
// can start from a named process with "use". allowName permits the string
// form.
func (r *fixtureReader) process(n *yaml.Node, path string, named map[string]*Process, allowName bool) *Process {
	n = resolve(n)
	if n == nil {
		return nil
	}

	if n.Kind == yaml.ScalarNode {
		if !allowName {
			r.report(n, CodeStructure, path, "expected a mapping")

			return nil
		}

		p, ok := named[n.Value]
		if !ok {
			r.report(n, CodeRequired, path, "no process named %q in processes", n.Value)

			return nil
		}

		cp := *p

		return &cp
	}

	m := r.mapping(n, path, processKeys...)
	if m == nil {
		return nil
	}

	p := &Process{}

	if name, ok := m.str("use"); ok {
		base, found := named[name]
		if !found {
			r.report(m.fields["use"], CodeRequired, m.pathOf("use"), "no process named %q in processes", name)
		} else {
			*p = *base
		}
	}

	if v, ok := m.str("binary"); ok {
		p.Binary = v
	}

	if v, ok := m.str("arguments"); ok {
		p.Arguments = v
	}

	if v, ok := m.str("cwd"); ok {
		p.Cwd = v
	}

	if v, ok := m.str("exec_id"); ok {
		p.ExecID = v
	}

	if v, ok := m.str("parent_exec_id"); ok {
		p.ParentExecID = v
	}

	if v, ok := m.str("pod"); ok {
		p.Pod = v
	}

	if v, ok := m.str("pod_namespace"); ok {
		p.PodNamespace = v
	}

	for _, f := range []struct {
		key string
		dst *uint32
	}{{"pid", &p.PID}, {"tid", &p.TID}, {"nspid", &p.NSPID}, {"uid", &p.UID}} {
		if v, ok := m.uint(f.key, 32); ok {
			*f.dst = uint32(v) //nolint:gosec // limited to 32 bits above.
		}
	}

	if n, ok := m.fields["caps"]; ok {
		if c, ok := r.capabilities(n, m.pathOf("caps")); ok {
			p.Caps, p.CapsKnown = c, true
		}
	}

	if n, ok := m.fields["ns"]; ok {
		p.Namespaces = r.namespaces(n, m.pathOf("ns"))
	}

	if n, ok := m.fields["exec_caps"]; ok {
		if c, ok := r.capabilities(n, m.pathOf("exec_caps")); ok {
			p.ExecCaps = &c
		}
	}

	if n, ok := m.fields["exec_ns"]; ok {
		p.ExecNamespaces = r.namespaces(n, m.pathOf("exec_ns"))
	}

	return p
}

// capabilities reads a capability list (the effective set) or a mapping of
// the three sets.
func (r *fixtureReader) capabilities(n *yaml.Node, path string) (Capabilities, bool) {
	n = resolve(n)
	if n == nil {
		return Capabilities{}, false
	}

	if n.Kind == yaml.SequenceNode || n.Kind == yaml.ScalarNode {
		names, ok := r.capList(n, path)

		return Capabilities{Effective: names}, ok
	}

	m := r.mapping(n, path, "permitted", "effective", "inheritable")
	if m == nil {
		return Capabilities{}, false
	}

	var c Capabilities

	ok := true

	for _, f := range []struct {
		key string
		dst *[]string
	}{{"permitted", &c.Permitted}, {"effective", &c.Effective}, {"inheritable", &c.Inheritable}} {
		if v, found := m.fields[f.key]; found {
			names, good := r.capList(v, m.pathOf(f.key))
			*f.dst = names
			ok = ok && good
		}
	}

	return c, ok
}

func (r *fixtureReader) capList(n *yaml.Node, path string) ([]string, bool) {
	names, ok := r.stringList(n, path)
	if !ok {
		return nil, false
	}

	names = normalizeCaps(names)

	for i, name := range names {
		if _, known := capNumber(name); !known {
			r.report(resolve(n), CodeValue, indexPath(path, i), "unknown capability %q", name)

			ok = false
		}
	}

	return names, ok
}

// namespaces reads {type: host | inum | {inum, host}}.
func (r *fixtureReader) namespaces(n *yaml.Node, path string) map[string]Namespace {
	m := r.mapping(n, path, namespaceTypes...)
	if m == nil {
		return nil
	}

	out := map[string]Namespace{}

	for _, typ := range namespaceTypes {
		v, ok := m.fields[typ]
		if !ok {
			continue
		}

		v = resolve(v)
		p := m.pathOf(typ)

		switch {
		case v != nil && v.Kind == yaml.ScalarNode && strings.EqualFold(v.Value, "host"):
			out[typ] = Namespace{IsHost: true}
		case v != nil && v.Kind == yaml.ScalarNode:
			if inum, ok := r.parseUint(v, p, 32); ok {
				out[typ] = Namespace{Inum: uint32(inum)} //nolint:gosec // limited to 32 bits above.
			}
		default:
			if nm := r.mapping(v, p, "inum", "host"); nm != nil {
				var ns Namespace

				if inum, ok := nm.uint("inum", 32); ok {
					ns.Inum = uint32(inum) //nolint:gosec // limited to 32 bits above.
				}

				ns.IsHost, _ = nm.boolean("host")
				out[typ] = ns
			}
		}
	}

	return out
}

func (r *fixtureReader) event(n *yaml.Node, path string, named map[string]*Process) *Event {
	m := r.mapping(n, path, eventKeys...)
	if m == nil {
		return nil
	}

	n = resolve(n)
	ev := &Event{Pos: Pos{File: r.file, Line: n.Line, Column: n.Column}}
	before := len(r.diags)

	ev.Name, _ = m.str("name")

	r.hook(m, ev)

	if n, ok := m.fields["process"]; ok {
		if p := r.process(n, m.pathOf("process"), named, true); p != nil {
			ev.Process = *p
		}
	}

	if n, ok := m.fields["parent"]; ok {
		ev.Parent = r.process(n, m.pathOf("parent"), named, true)
	}

	if names, ok := m.strList("ancestors"); ok {
		ev.Ancestors = names
	} else if ev.Parent != nil && !m.has("ancestors") {
		ev.Ancestors = []string{ev.Parent.Binary}
	}

	if n, ok := m.fields["args"]; ok {
		r.args(n, m.pathOf("args"), ev)
	}

	if n, ok := m.fields["return"]; ok {
		if v, ok := r.arg(n, m.pathOf("return")); ok {
			ev.Return = &v
		}
	}

	if s, ok := m.str("time"); ok {
		t, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			r.report(m.fields["time"], CodeValue, m.pathOf("time"), "%q is not an RFC 3339 time", s)
		}

		ev.Time = t
	}

	if n, ok := m.fields["expect"]; ok {
		ev.Observed = r.expect(n, m.pathOf("expect"))
	}

	if len(r.diags) > before {
		return nil
	}

	return ev
}

func (r *fixtureReader) hook(m *fixtureMap, ev *Event) {
	kp, hasK := m.str("kprobe")
	tp, hasT := m.str("tracepoint")
	lsm, hasL := m.str("lsm")
	up, hasU := m.str("uprobe")
	usdt, hasP := m.str("usdt")

	hooks := 0

	for _, k := range []string{"kprobe", "tracepoint", "lsm", "uprobe", "usdt"} {
		if m.has(k) {
			hooks++
		}
	}

	if m.has("symbol") && !hasU {
		r.report(m.fields["symbol"], CodeStructure, m.pathOf("symbol"), "symbol belongs to an event with a uprobe")
	}

	if m.has("probe") && !hasP {
		r.report(m.fields["probe"], CodeStructure, m.pathOf("probe"), "probe belongs to an event with a usdt")
	}

	switch {
	case hooks > 1:
		r.report(m.node, CodeStructure, m.path, "an event has one of kprobe, tracepoint, lsm, uprobe or usdt")
	case hasU:
		ev.Kind, ev.Path = EventUprobe, up
		if up == "" {
			r.report(m.fields["uprobe"], CodeValue, m.pathOf("uprobe"), "the binary path is empty")
		}

		ev.Symbol, _ = m.str("symbol")
	case hasP:
		ev.Kind, ev.Path = EventUSDT, usdt
		if usdt == "" {
			r.report(m.fields["usdt"], CodeValue, m.pathOf("usdt"), "the binary path is empty")
		}

		probe, _ := m.str("probe")

		var ok bool

		ev.Provider, ev.Probe, ok = strings.Cut(probe, ":")
		if !ok || ev.Provider == "" || ev.Probe == "" {
			at := m.fields["probe"]
			if at == nil {
				at = m.node
			}

			r.report(at, CodeValue, m.pathOf("probe"), "%q is not provider:name, such as libc:setjmp", probe)
		}
	case hasL:
		ev.Kind, ev.Function = EventLSM, lsm
		if lsm == "" {
			r.report(m.fields["lsm"], CodeValue, m.pathOf("lsm"), "the hook name is empty")
		}
	case hasK:
		ev.Kind, ev.Function = EventKprobe, kp
		if kp == "" {
			r.report(m.fields["kprobe"], CodeValue, m.pathOf("kprobe"), "the function name is empty")
		}
	case hasT:
		ev.Kind = EventTracepoint

		subsys, event, ok := strings.Cut(tp, "/")
		if !ok || subsys == "" || event == "" {
			r.report(m.fields["tracepoint"], CodeValue, m.pathOf("tracepoint"),
				"%q is not subsystem/event, such as syscalls/sys_enter_openat", tp)
		}

		ev.Subsystem, ev.Event = subsys, event
	case hooks == 0:
		r.report(m.node, CodeRequired, m.path, "an event needs kprobe, tracepoint, lsm, uprobe or usdt")
	}
}

func (r *fixtureReader) args(n *yaml.Node, path string, ev *Event) {
	n = resolve(n)
	if n == nil || n.Kind != yaml.SequenceNode {
		r.report(n, CodeStructure, path, "expected a list of arguments")

		return
	}

	for i, a := range n.Content {
		if v, ok := r.arg(a, indexPath(path, i)); ok {
			ev.Args = append(ev.Args, v)
		}
	}
}

// arg reads one argument: a mapping with one value key and an optional
// label.
func (r *fixtureReader) arg(n *yaml.Node, path string) (Value, bool) {
	m := r.mapping(n, path, argKeys...)
	if m == nil {
		return Value{}, false
	}

	var kinds []string

	for _, k := range argKeys[1:] {
		if m.has(k) {
			kinds = append(kinds, k)
		}
	}

	if len(kinds) != 1 {
		if len(kinds) == 0 {
			r.report(m.node, CodeRequired, path, "an argument needs one of %s", strings.Join(argKeys[1:], ", "))
		} else {
			r.report(m.node, CodeStructure, path, "an argument has one value, got %s", strings.Join(kinds, " and "))
		}

		return Value{}, false
	}

	v := Value{Type: kinds[0]}
	v.Label, _ = m.str("label")

	ok := r.argValue(m, kinds[0], &v)

	return v, ok
}

func (r *fixtureReader) argValue(m *fixtureMap, kind string, v *Value) bool {
	node := m.fields[kind]
	path := m.pathOf(kind)

	switch kind {
	case "int", "long":
		n, ok := m.int(kind)
		v.Kind, v.Int = ValueInt, n

		return ok
	case "uint", "size":
		n, ok := m.uint(kind, 64)
		v.Kind, v.Uint = ValueUint, n

		return ok
	case "string":
		s, ok := m.str(kind)
		v.Kind, v.Str = ValueString, s

		return ok
	case "bytes":
		s, ok := m.str(kind)
		v.Kind, v.Bytes = ValueBytes, []byte(s)

		return ok
	case "base64":
		s, ok := m.str(kind)
		if !ok {
			return false
		}

		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			r.report(resolve(node), CodeValue, path, "not base64: %v", err)

			return false
		}

		v.Kind, v.Bytes, v.Type = ValueBytes, b, "bytes"

		return true
	case "file", "path":
		return r.pathArg(node, path, v)
	case "sock", "skb":
		return r.sockArg(node, path, v)
	case "sockaddr":
		sm := r.mapping(node, path, "family", "addr", "port")
		if sm == nil {
			return false
		}

		s := &Sock{}
		s.Family, _ = sm.str("family")
		s.Daddr, _ = sm.str("addr")
		s.Dport, _ = sm.port("port")
		v.Kind, v.Sock = ValueSock, s

		return true
	case "caps":
		c, ok := r.capabilities(node, path)
		v.Kind, v.Caps = ValueCaps, &c

		return ok
	case "capability":
		return r.capabilityArg(node, path, v)
	default: // other
		return r.otherArg(node, path, v)
	}
}

func (r *fixtureReader) pathArg(node *yaml.Node, path string, v *Value) bool {
	node = resolve(node)
	v.Kind = ValuePath

	if node != nil && node.Kind == yaml.ScalarNode {
		v.Str = node.Value

		return true
	}

	pm := r.mapping(node, path, "path", "flags", "permission")
	if pm == nil {
		return false
	}

	v.Str, _ = pm.str("path")
	v.Flags, _ = pm.str("flags")
	v.Permission, _ = pm.str("permission")

	return true
}

func (r *fixtureReader) sockArg(node *yaml.Node, path string, v *Value) bool {
	sm := r.mapping(node, path, "family", "type", "protocol", "state", "saddr", "daddr", "sport", "dport")
	if sm == nil {
		return false
	}

	s := &Sock{}
	s.Family, _ = sm.str("family")
	s.Type, _ = sm.str("type")
	s.Protocol, _ = sm.str("protocol")
	s.State, _ = sm.str("state")
	s.Saddr, _ = sm.str("saddr")
	s.Daddr, _ = sm.str("daddr")
	s.Sport, _ = sm.port("sport")
	s.Dport, _ = sm.port("dport")
	v.Kind, v.Sock = ValueSock, s

	return true
}

func (r *fixtureReader) capabilityArg(node *yaml.Node, path string, v *Value) bool {
	node = resolve(node)
	if node == nil || node.Kind != yaml.ScalarNode {
		r.report(node, CodeStructure, path, "expected a capability name or number")

		return false
	}

	if num, err := parseCapNumber(node.Value); err == nil {
		if num < 0 || num >= len(capNames) {
			r.report(node, CodeValue, path, "capability number %d is out of range", num)

			return false
		}

		v.Kind, v.Int, v.Str = ValueInt, int64(num), capNames[num]

		return true
	}

	num, ok := capNumber(node.Value)
	if !ok {
		r.report(node, CodeValue, path, "unknown capability %q", node.Value)

		return false
	}

	v.Kind, v.Int, v.Str = ValueInt, int64(num), capNames[num]

	return true
}

func parseCapNumber(s string) (int, error) {
	n, err := strconv.ParseInt(s, 0, 32)

	return int(n), err
}

func (r *fixtureReader) otherArg(node *yaml.Node, path string, v *Value) bool {
	var data any
	if err := resolve(node).Decode(&data); err != nil {
		r.report(resolve(node), CodeStructure, path, "cannot read the value: %v", err)

		return false
	}

	raw, err := json.Marshal(map[string]any{"other": data})
	if err != nil {
		r.report(resolve(node), CodeStructure, path, "the value is not representable as JSON: %v", err)

		return false
	}

	v.Kind, v.Raw = ValueOther, raw

	return true
}

func (r *fixtureReader) expect(n *yaml.Node, path string) *Observed {
	m := r.mapping(n, path, expectKeys...)
	if m == nil {
		return nil
	}

	o := &Observed{}

	selectorNone := false

	if sn, ok := m.scalar("selector"); ok {
		sel := -1

		if strings.EqualFold(sn.Value, "none") {
			selectorNone = true
		} else if v, ok := r.parseUint(sn, m.pathOf("selector"), 16); ok {
			sel = int(v)
		}

		o.Selector = &sel
	}

	if n, ok := m.fields["actions"]; ok {
		names, _ := r.stringList(n, m.pathOf("actions"))
		for i, name := range names {
			a, ok := canonicalAction(name)
			if !ok {
				r.report(resolve(n), CodeAction, indexPath(m.pathOf("actions"), i), "unknown action %q", name)

				continue
			}

			o.Actions = append(o.Actions, a)
		}

		if len(o.Actions) > 0 {
			o.Action = string(o.Actions[0])
		}
	}

	o.Posted = !selectorNone && !slices.Contains(o.Actions, ActionNoPost)
	if v, ok := m.boolean("posted"); ok {
		o.Posted = v
	}

	o.Killed, _ = m.boolean("killed")

	if v, ok := m.int("errno"); ok {
		if v < 0 || v > 4095 {
			r.report(m.fields["errno"], CodeValue, m.pathOf("errno"), "errno %d is not between 0 and 4095", v)
		}

		o.Errno = int32(v) //nolint:gosec // range checked above.
	}

	o.PolicyName, _ = m.str("policy")
	o.Message, _ = m.str("message")
	o.Tags, _ = m.strList("tags")

	return o
}

func canonicalAction(s string) (ActionName, bool) {
	for _, a := range actionNames {
		if strings.EqualFold(string(a), s) {
			return a, true
		}
	}

	return "", false
}
