package tetragon

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// neutral is the binary, parent binary and text that a generated event uses
// when a filter does not name it, and the value that stands for "something
// the filter does not list".
const (
	neutralBinary = "/neutral"
	neutralPID    = 1000
	otherPID      = 31337
	otherNS       = 4026539999
	hostNS        = 4026531840
)

// cand is one value a dimension of a generated event can take.
type cand struct {
	// key tells candidates of the same dimension apart.
	key string

	// desc describes what it sets, for the report.
	desc string

	apply func(*Event)
}

// dim is one thing that varies: an argument, the binary, the PIDs.
type dim struct {
	name  string
	index int
	cands []*cand
	byKey map[string]*cand
}

// sat is a value of a filter with whether it is expected to satisfy that
// filter; the values that do pick the event that satisfies a whole selector.
type sat struct {
	c  *cand
	ok bool
}

func (d *dim) add(c cand, ok bool) sat {
	if old := d.byKey[c.key]; old != nil {
		return sat{old, ok}
	}

	p := &c
	d.cands = append(d.cands, p)
	d.byKey[c.key] = p

	return sat{p, ok}
}

// pick is the value of a dimension that satisfies one filter.
type pick struct {
	d *dim
	c *cand
}

// gen builds the events of one hook identity.
type gen struct {
	id   *identity
	base *Hook

	dims   []*dim
	byName map[string]*dim

	// selectors has the satisfying picks of each selector of both policies.
	selectors [][]pick

	skipped []string
	notes   []string
}

func newGen(id *identity) *gen {
	return &gen{id: id, base: id.richest(), byName: map[string]*dim{}}
}

func (g *gen) dim(name string) *dim {
	if d := g.byName[name]; d != nil {
		return d
	}

	d := &dim{name: name, index: len(g.dims), byKey: map[string]*cand{}}
	g.dims = append(g.dims, d)
	g.byName[name] = d

	return d
}

func (g *gen) skip(h *Hook, format string, args ...any) {
	s := fmt.Sprintf("%s %s: %s", g.id.desc, hookPath(h), fmt.Sprintf(format, args...))
	if !slices.Contains(g.skipped, s) {
		g.skipped = append(g.skipped, s)
	}
}

// collect reads the filters of every selector of both policies.
func (g *gen) collect() {
	for _, side := range []struct {
		p  *Policy
		hs []*Hook
	}{{g.id.pa, g.id.a}, {g.id.pb, g.id.b}} {
		for _, h := range side.hs {
			if h != g.base && len(h.Args) != len(g.base.Args) {
				g.notes = append(g.notes, fmt.Sprintf("%s %s has %d args where %s has %d: events follow the longer list", g.id.desc, hookPath(h), len(h.Args), hookPath(g.base), len(g.base.Args)))
			}

			if len(h.Unsupported) > 0 {
				g.skip(h, "%s is not evaluated", strings.Join(h.Unsupported, ", "))
			}

			for _, s := range h.Selectors {
				g.selector(side.p, h, s)
			}
		}
	}
}

func (g *gen) selector(p *Policy, h *Hook, s *Selector) {
	var picks []pick

	keep := func(d *dim, cs []sat) {
		for _, c := range cs {
			if c.ok {
				picks = append(picks, pick{d, c.c})

				return
			}
		}
	}

	for _, f := range s.MatchArgs {
		if d, cs := g.argFilter(p, h, f, false); d != nil {
			keep(d, cs)
		}
	}

	for _, f := range s.MatchReturnArgs {
		if d, cs := g.argFilter(p, h, f, true); d != nil {
			keep(d, cs)
		}
	}

	for _, f := range s.MatchBinaries {
		d, cs := g.binaries("binary", f, func(e *Event, b string) { e.Process.Binary = b })
		keep(d, cs)
	}

	for _, f := range s.MatchParentBinaries {
		d, cs := g.binaries("parentBinary", f, func(e *Event, b string) { e.Parent.Binary = b })
		keep(d, cs)
	}

	for i, f := range s.MatchPIDs {
		if i > 0 {
			break // Tetragon reads the first matchPIDs entry only.
		}

		d, cs := g.pids(f)
		keep(d, cs)
	}

	for _, f := range s.MatchNamespaces {
		if d, cs := g.namespace(h, f); d != nil {
			keep(d, cs)
		}
	}

	for _, f := range s.MatchCapabilities {
		if d, cs := g.capability(h, f); d != nil {
			keep(d, cs)
		}
	}

	if len(s.MatchNamespaceChanges) > 0 {
		g.skip(h, "selector %d: matchNamespaceChanges needs the history of the process", s.Index)
	}

	if len(s.MatchCapabilityChanges) > 0 {
		g.skip(h, "selector %d: matchCapabilityChanges needs the history of the process", s.Index)
	}

	if len(s.Unsupported) > 0 {
		g.skip(h, "selector %d: %s is not evaluated", s.Index, strings.Join(s.Unsupported, ", "))
	}

	if len(picks) > 0 {
		g.selectors = append(g.selectors, picks)
	}
}

// bases returns the starting points: the neutral event, then one event per
// selector that satisfies as many of its filters as could be generated.
func (g *gen) bases() [][]*cand {
	out := [][]*cand{make([]*cand, len(g.dims))}
	seen := map[string]bool{specKey(out[0]): true}

	for _, picks := range g.selectors {
		spec := make([]*cand, len(g.dims))
		for _, p := range picks {
			spec[p.d.index] = p.c
		}

		if k := specKey(spec); !seen[k] {
			seen[k] = true

			out = append(out, spec)
		}
	}

	return out
}

// variants returns base itself and then base with each dimension set to each
// of its other values.
func (g *gen) variants(base []*cand) [][]*cand {
	out := [][]*cand{base}

	for i, d := range g.dims {
		for _, c := range d.cands {
			if base[i] == c {
				continue
			}

			s := slices.Clone(base)
			s[i] = c

			out = append(out, s)
		}
	}

	return out
}

// build makes the event of spec and lists what it sets.
func (g *gen) build(spec []*cand) (*Event, []string) {
	ev := g.neutral()

	var changes []string

	for _, c := range spec {
		if c == nil {
			continue
		}

		c.apply(ev)

		changes = append(changes, c.desc)
	}

	return ev, changes
}

// neutral builds the event every generated event starts from: the right hook,
// an empty value for each argument, and a process that no filter names.
func (g *gen) neutral() *Event {
	ev := &Event{
		Process: Process{PID: neutralPID, NSPID: neutralPID, Binary: neutralBinary, CapsKnown: true, Namespaces: map[string]Namespace{}},
		Parent:  &Process{PID: 1, NSPID: 1, Binary: neutralBinary, CapsKnown: true},
	}

	for _, key := range namespaceKeys {
		ev.Process.Namespaces[key] = Namespace{Inum: otherNS}
	}

	switch g.id.kind {
	case HookTracepoint:
		ev.Kind, ev.Subsystem, ev.Event = EventTracepoint, g.id.subsystem, g.id.ev
	case HookLSM:
		ev.Kind, ev.Function = EventLSM, g.id.fn
	case HookUprobe:
		ev.Kind, ev.Path, ev.Symbol = EventUprobe, g.id.path, g.id.symbol
	case HookUSDT:
		ev.Kind, ev.Path, ev.Provider, ev.Probe = EventUSDT, g.id.path, g.id.provider, g.id.probe
	default:
		ev.Kind, ev.Function = EventKprobe, g.id.fn
	}

	for _, a := range g.base.Args {
		ev.Args = append(ev.Args, neutralValue(a))
	}

	if g.base.ReturnArg != nil {
		v := neutralValue(*g.base.ReturnArg)
		ev.Return = &v
	}

	return ev
}

// neutralValue is the value of an argument that no filter was written for.
func neutralValue(a Arg) Value {
	v := Value{Type: a.Type, Label: a.Label}

	switch classify(a.Type) {
	case classNum:
		k := numKinds[a.Type]
		if k.parse == parseCaps {
			v.Kind, v.Caps = ValueCaps, &Capabilities{}
		} else {
			v = numValue(a.Type, k, 0)
			v.Label = a.Label
		}
	case classString, classBuf, classSockaddrUn:
		v.Kind = ValueString
	case classPath:
		v.Kind = ValuePath
	case classSock:
		v.Kind, v.Sock = ValueSock, &Sock{}
	case classAuto:
		v.Kind = ValueInt
	default:
		v.Kind = ValueOther
	}

	return v
}

func numValue(typ string, k numKind, raw uint64) Value {
	raw = k.raw(raw)
	v := Value{Type: typ}

	switch {
	case !k.signed:
		v.Kind, v.Uint = ValueUint, raw
	case k.bits == 32:
		v.Kind, v.Int = ValueInt, int64(int32(uint32(raw)))
	default:
		v.Kind, v.Int = ValueInt, int64(raw)
	}

	return v
}

// resolveValues replaces "list:NAME" values by the members of the list.
func resolveValues(p *Policy, values []string) ([]string, error) {
	var out []string

	for _, v := range values {
		name, ok := strings.CutPrefix(v, "list:")
		if !ok {
			out = append(out, v)

			continue
		}

		l := p.List(name)
		if l == nil {
			return nil, fmt.Errorf("list %q is not defined", name)
		}

		out = append(out, l.Values...)
	}

	return out, nil
}

// argFilter adds the values that probe one matchArgs or matchReturnArgs
// entry and returns the dimension and the values of this filter.
func (g *gen) argFilter(p *Policy, h *Hook, f ArgFilter, ret bool) (*dim, []sat) {
	var (
		a    Arg
		name string
		set  func(*Event, Value)
	)

	if ret {
		if h.ReturnArg == nil {
			return nil, nil
		}

		a, name = *h.ReturnArg, "return"
		set = func(e *Event, v Value) { e.Return = &v }
	} else {
		if len(f.Args) > 1 {
			g.skip(h, "filter on args %v compares several arguments", f.Args)

			return nil, nil
		}

		pos, err := resolveArgs(h, f)
		if err != nil {
			g.skip(h, "%v", err)

			return nil, nil
		}

		a = h.Args[pos[0]]

		at := slices.IndexFunc(g.base.Args, func(x Arg) bool { return x.Index == a.Index })
		if at < 0 {
			g.skip(h, "arg %d is not an argument of %s", a.Index, hookPath(g.base))

			return nil, nil
		}

		name = fmt.Sprintf("arg %d", a.Index)
		set = func(e *Event, v Value) { e.Args[at] = v }
	}

	values, err := resolveValues(p, f.Values)
	if err != nil {
		g.skip(h, "%s: %v", name, err)

		return nil, nil
	}

	vals, why := argValues(a.Type, f.Operator, values)
	if why != "" {
		g.skip(h, "%s (%s) filter %s: %s", name, a.Type, f.Operator, why)

		return nil, nil
	}

	d := g.dim(name)

	var out []sat

	for _, v := range vals {
		val := v.val
		val.Label = a.Label

		out = append(out, d.add(cand{
			key:   v.key,
			desc:  fmt.Sprintf("%s (%s) = %s", name, a.Type, v.show),
			apply: func(e *Event) { set(e, val) },
		}, v.sat))
	}

	return d, out
}

// argVal is one value for an argument.
type argVal struct {
	key, show string
	val       Value
	sat       bool
}

// argValues derives, from the values of a filter, those that satisfy it and
// those that just miss it. The second result is why none could be built.
func argValues(typ string, op Operator, values []string) ([]argVal, string) {
	switch cls := classify(typ); cls {
	case classNum:
		return numArgValues(typ, op, values)
	case classString, classBuf, classPath:
		return textArgValues(cls, op, values)
	case classAuto:
		return nil, "the type comes from the event"
	default:
		return nil, "values of this type are not generated"
	}
}

func numArgValues(typ string, op Operator, values []string) ([]argVal, string) {
	k := numKinds[typ]
	if k.parse == parseCaps {
		return nil, "capability arguments are not generated"
	}

	var out []argVal

	add := func(raw uint64, sat bool) {
		raw = k.raw(raw)
		v := numValue(typ, k, raw)

		out = append(out, argVal{key: strconv.FormatUint(raw, 10), show: fmtNum(k, raw), val: v, sat: sat})
	}

	base := 0
	if op == OpInMap || op == OpNotInMap {
		base = 10
	}

	for _, s := range values {
		switch op {
		case OpEqual, OpNotEqual, OpInMap, OpNotInMap:
			lo, hi, isRange := strings.Cut(s, ":")
			if op == OpEqual || op == OpNotEqual {
				lo, hi, isRange = s, s, false
			}

			l, err := k.parseValue(lo, base)
			if err != nil {
				if k.syscall && (op == OpInMap || op == OpNotInMap) {
					return nil, "system call names are not generated"
				}

				return nil, err.Error()
			}

			h := l
			if isRange {
				if h, err = k.parseValue(hi, base); err != nil {
					return nil, err.Error()
				}
			}

			in := op == OpEqual || op == OpInMap

			add(l-1, !in)
			add(l, in)
			add(h, in)
			add(h+1, !in)
		case OpGreaterThan, OpLessThan:
			v, err := k.parseValue(s, 0)
			if err != nil {
				return nil, err.Error()
			}

			add(v, false)

			if op == OpGreaterThan {
				add(v+1, true)
			} else {
				add(v-1, true)
			}
		case OpMask:
			v, err := k.parseValue(s, 0)
			if err != nil {
				return nil, err.Error()
			}

			add(v, true)
			add(0, false)
			add(^uint64(0), true)
		case OpInRange, OpNotInRange:
			lo, hi, ok := strings.Cut(s, ":")
			if !ok {
				return nil, fmt.Sprintf("range %q is not min:max", s)
			}

			l, err := k.parseValue(lo, 0)
			if err != nil {
				return nil, err.Error()
			}

			h, err := k.parseValue(hi, 0)
			if err != nil {
				return nil, err.Error()
			}

			in := op == OpInRange

			add(l-1, !in)
			add(l, in)
			add(h, in)
			add(h+1, !in)
		default:
			return nil, fmt.Sprintf("operator %s is not generated for numbers", op)
		}
	}

	return out, ""
}

func textArgValues(cls argClass, op Operator, values []string) ([]argVal, string) {
	switch op {
	case OpEqual, OpNotEqual, OpPrefix, OpNotPrefix, OpPostfix, OpNotPostfix, OpSubString, OpSubStringIgnCase:
	default:
		return nil, fmt.Sprintf("operator %s is not generated for text", op)
	}

	negated := op == OpNotEqual || op == OpNotPrefix || op == OpNotPostfix

	var out []argVal

	add := func(s string, sat bool) {
		v := Value{Kind: ValueString, Str: s}
		if cls == classPath {
			v.Kind = ValuePath
		}

		out = append(out, argVal{key: s, show: strconv.Quote(s), val: v, sat: sat})
	}

	for _, s := range values {
		s = strings.TrimRight(s, "\x00")

		add(s, !negated)
		add(s+"x", false)
		add("x"+s, false)

		if op == OpSubStringIgnCase {
			add(strings.ToUpper(s), true)
		}
	}

	add(neutralBinary, negated)

	return out, ""
}

// binaries adds the values that probe a matchBinaries entry.
func (g *gen) binaries(name string, f BinaryFilter, set func(*Event, string)) (*dim, []sat) {
	d := g.dim(name)
	negated := f.Operator == OpNotIn || f.Operator == OpNotPrefix || f.Operator == OpNotPostfix

	var out []sat

	for _, v := range f.Values {
		out = append(out, d.add(cand{key: v, desc: fmt.Sprintf("%s = %q", processField(name), v), apply: func(e *Event) { set(e, v) }}, !negated))
	}

	out = append(out, d.add(cand{key: neutralBinary, desc: fmt.Sprintf("%s = %q", processField(name), neutralBinary), apply: func(e *Event) { set(e, neutralBinary) }}, negated))

	return d, out
}

func processField(name string) string {
	if name == "parentBinary" {
		return "parent.binary"
	}

	return "process.binary"
}

// pids adds the values that probe a matchPIDs entry.
func (g *gen) pids(f PIDFilter) (*dim, []sat) {
	name := "pid"
	if f.IsNamespacePID {
		name = "nspid"
	}

	set := func(e *Event, n uint32) {
		if f.IsNamespacePID {
			e.Process.NSPID = n
		} else {
			e.Process.PID = n
		}
	}

	d := g.dim(name)
	negated := f.Operator == OpNotIn

	var out []sat

	for _, v := range f.Values {
		out = append(out, d.add(cand{key: strconv.FormatUint(uint64(v), 10), desc: fmt.Sprintf("process.%s = %d", name, v), apply: func(e *Event) { set(e, v) }}, !negated))
	}

	out = append(out, d.add(cand{key: strconv.Itoa(otherPID), desc: fmt.Sprintf("process.%s = %d", name, otherPID), apply: func(e *Event) { set(e, otherPID) }}, negated))

	return d, out
}

// namespace adds the values that probe a matchNamespaces entry.
func (g *gen) namespace(h *Hook, f NamespaceFilter) (*dim, []sat) {
	key, ok := namespaceKeys[strings.ToLower(f.Namespace)]
	if !ok {
		g.skip(h, "unknown namespace %q", f.Namespace)

		return nil, nil
	}

	d := g.dim("ns." + key)
	negated := f.Operator == OpNotIn

	add := func(ns Namespace, ok bool) sat {
		show := strconv.FormatUint(uint64(ns.Inum), 10)
		if ns.IsHost {
			show += " (host)"
		}

		return d.add(cand{
			key:  show,
			desc: fmt.Sprintf("process.namespaces[%s] = %s", key, show),
			apply: func(e *Event) {
				e.Process.Namespaces[key] = ns
			},
		}, ok)
	}

	var out []sat

	for _, s := range f.Values {
		if s == "host_ns" {
			out = append(out, add(Namespace{Inum: hostNS, IsHost: true}, !negated))

			continue
		}

		n, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			g.skip(h, "namespace value %q is neither an inode nor host_ns", s)

			continue
		}

		out = append(out, add(Namespace{Inum: uint32(n)}, !negated))
	}

	return d, append(out, add(Namespace{Inum: otherNS}, negated))
}

// capability adds the values that probe a matchCapabilities entry.
func (g *gen) capability(h *Hook, f CapabilityFilter) (*dim, []sat) {
	typ := strings.ToLower(f.Type)
	if typ != "effective" && typ != "permitted" && typ != "inheritable" {
		g.skip(h, "capability set %q", f.Type)

		return nil, nil
	}

	set := func(e *Event, names []string) {
		e.Process.CapsKnown = true

		switch typ {
		case "effective":
			e.Process.Caps.Effective = names
		case "permitted":
			e.Process.Caps.Permitted = names
		default:
			e.Process.Caps.Inheritable = names
		}
	}

	d := g.dim("caps." + typ)
	negated := f.Operator == OpNotIn
	holds := slices.Clone(f.Values)

	return d, []sat{
		d.add(cand{key: "has:" + strings.Join(holds, ","), desc: fmt.Sprintf("process.caps.%s = %v", typ, holds), apply: func(e *Event) { set(e, holds) }}, !negated),
		d.add(cand{key: "none", desc: fmt.Sprintf("process.caps.%s = []", typ), apply: func(e *Event) { set(e, nil) }}, negated),
	}
}
