package policy

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/tehmaze/bpf/seccomp"
)

// MarshalOptions tunes Marshal.
type MarshalOptions struct {
	// Name is metadata.name, a DNS label. Required.
	Name string

	// Description is spec.description; "" leaves it out.
	Description string

	// NoGroups writes every system call by name instead of compressing
	// lists into groups.
	NoGroups bool
}

// Marshal writes p as one SeccompPolicy document that Compile, for the
// architectures of p, turns into a filter with the verdicts of p. Calls with
// the same action and architectures and no conditions share a rule, written
// with built-in groups where a group stands for exactly such calls. Rules of
// p that name a group are written as their members. A name that none of the
// architectures of p has matches nothing and is left out. The same policy
// gives the same bytes.
//
// A policy the language cannot say is an error that names the rule and wraps
// seccomp.ErrNotRepresentable: an errno above 4095, an errno of 0 as the
// default, a badArchAction of Errno or Trace, a condition on an argument the
// call does not have, and the cases of the i386 multiplexers socketcall and
// ipc, such as a condition on socket that applies to i386.
func Marshal(p *seccomp.Policy, opts MarshalOptions) ([]byte, error) {
	if p == nil {
		return nil, errors.New("policy: marshal: nil policy")
	}

	if opts.Name == "" || len(opts.Name) > 63 || !dnsLabelRE.MatchString(opts.Name) {
		return nil, fmt.Errorf("policy: marshal: name %q is not a DNS label", opts.Name)
	}

	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("policy: marshal: %w", err)
	}

	m := &marshaller{p: p, calls: map[callKey]*callForms{}}

	def, err := defaultFields(p)
	if err != nil {
		return nil, err
	}

	if err := m.collect(); err != nil {
		return nil, err
	}

	rules, err := m.rules(opts.NoGroups)
	if err != nil {
		return nil, err
	}

	arches := make([]*yaml.Node, len(p.Arches))
	for i, a := range p.Arches {
		arches[i] = yamlString(a.String())
	}

	spec := yamlMap()
	if opts.Description != "" {
		spec.add("description", yamlString(opts.Description))
	}

	spec.add("target", yamlMap().add("architectures", yamlFlow(arches)).node)

	for _, f := range def {
		spec.add(f.key, f.value)
	}

	if len(rules) > 0 {
		spec.add("rules", yamlSeq(rules))
	}

	root := yamlMap().
		add("apiVersion", yamlString(APIVersion)).
		add("kind", yamlString(Kind)).
		add("metadata", yamlMap().add("name", yamlString(opts.Name)).node).
		add("spec", spec.node)

	var buf bytes.Buffer

	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)

	if err := enc.Encode(root.node); err != nil {
		return nil, fmt.Errorf("policy: marshal: %w", err)
	}

	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("policy: marshal: %w", err)
	}

	return buf.Bytes(), nil
}

type field struct {
	key   string
	value *yaml.Node
}

// defaultFields are the fields of spec for the actions of the policy itself.
func defaultFields(p *seccomp.Policy) ([]field, error) {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", seccomp.ErrNotRepresentable, fmt.Sprintf(format, args...))
	}

	name, args, err := actionFields(p.DefaultAction)
	if err != nil {
		return nil, bad("default action: %v", err)
	}

	if p.DefaultAction == seccomp.ActErrno(0) {
		return nil, bad("default action: errno 0 cannot be the default, since defaultAction has no allowZero")
	}

	out := []field{{"defaultAction", yamlString(name)}}

	if args.errno != nil {
		out = append(out, field{"defaultArgError", args.errno})
	}

	if args.message != nil {
		out = append(out, field{"defaultArgMessage", args.message})
	}

	if act := p.BadArchAction; act != seccomp.ActKillThread {
		switch act.Kind() {
		case seccomp.ActErrnoBase, seccomp.ActTraceBase:
			return nil, bad("badArchAction: the language has no Errno or Trace for a bad architecture")
		}

		n, _, err := actionFields(act)
		if err != nil {
			return nil, bad("badArchAction: %v", err)
		}

		out = append(out, field{"badArchAction", yamlString(n)})
	}

	return out, nil
}

// actionArgs are the argument fields of an action.
type actionArgs struct {
	errno     *yaml.Node
	allowZero bool
	message   *yaml.Node
}

func actionFields(a seccomp.Action) (string, actionArgs, error) {
	var args actionArgs

	switch a.Kind() {
	case seccomp.ActAllow:
		return "Allow", args, nil
	case seccomp.ActLog:
		return "Log", args, nil
	case seccomp.ActTrap:
		return "Trap", args, nil
	case seccomp.ActNotify:
		return "Notify", args, nil
	case seccomp.ActKillThread:
		return "KillThread", args, nil
	case seccomp.ActKillProcess:
		return "KillProcess", args, nil
	case seccomp.ActErrnoBase:
		n := a.Data()
		if n > maxErrno {
			return "", args, fmt.Errorf("errno %d is above %d", n, maxErrno)
		}

		if name := ErrnoName(n); name != "" && n != 0 {
			args.errno = yamlString(name)
		} else {
			args.errno = yamlInt(uint64(n))
		}

		args.allowZero = n == 0

		return "Errno", args, nil
	case seccomp.ActTraceBase:
		if a.Data() != 0 {
			args.message = yamlInt(uint64(a.Data()))
		}

		return "Trace", args, nil
	}

	return "", args, fmt.Errorf("unknown action %#x", uint32(a))
}

// marshalCond is a condition in the normal form of a filter: the values cut
// to the bits that are compared.
type marshalCond struct {
	arg   uint8
	op    seccomp.Op
	w32   bool // compares 32 bits
	v, v2 uint64
}

// normalize returns the conditions as a filter compares them for the call:
// on a 32-bit ABI (narrow) only the low words count, and the width is that
// of the argument, so that the language writes none.
func normalize(conds []marshalCond, name string, narrow bool) []marshalCond {
	out := make([]marshalCond, len(conds))

	for i, c := range conds {
		if narrow || c.w32 {
			c.v, c.v2 = uint64(uint32(c.v)), uint64(uint32(c.v2))
		}

		if c.op == seccomp.OpMaskedEqual {
			c.v2 &= c.v
		} else {
			c.v2 = 0
		}

		if narrow {
			w, _, _ := declaredWidth(name, int(c.arg))
			c.w32 = w == 32
		}

		out[i] = c
	}

	slices.SortFunc(out, compareCond)

	return slices.Compact(out)
}

func compareCond(a, b marshalCond) int {
	width := func(w32 bool) int {
		if w32 {
			return 32
		}

		return 64
	}

	return cmp.Or(cmp.Compare(a.arg, b.arg), cmp.Compare(a.op, b.op), cmp.Compare(width(a.w32), width(b.w32)),
		cmp.Compare(a.v, b.v), cmp.Compare(a.v2, b.v2))
}

func condKey(conds []marshalCond) string { return fmt.Sprint(conds) }

// fits32 reports whether the language accepts v for a 32-bit ABI.
func fits32(conds []marshalCond) bool {
	for _, c := range conds {
		if _, ok := fit(c.v, 32); !ok {
			return false
		}

		if _, ok := fit(c.v2, 32); !ok {
			return false
		}
	}

	return true
}

type callKey struct {
	name   string
	action seccomp.Action
}

// form is one set of conditions and the architectures it applies to.
type form struct {
	conds  []marshalCond
	arches map[seccomp.Arch]bool
}

// callForms is what the policy says about one call with one action.
type callForms struct {
	// rule is the first rule of the policy that says it.
	rule int

	wide map[string]*form

	// narrow are the contributions of 32-bit architectures.
	narrow []narrowForm

	// mux are the conditions that apply to i386 through socketcall or ipc
	// for a call its table does not have.
	mux map[string]bool
}

type narrowForm struct {
	arch  seccomp.Arch
	conds []marshalCond
}

type marshaller struct {
	p     *seccomp.Policy
	calls map[callKey]*callForms
}

func (m *marshaller) errorf(rule int, format string, args ...any) error {
	return fmt.Errorf("%w: rule %d (%s): %s", seccomp.ErrNotRepresentable, rule, m.p.Rules[rule].Syscall, fmt.Sprintf(format, args...))
}

// has returns the architectures of the policy whose table has name.
func (m *marshaller) has(name string) []seccomp.Arch {
	var out []seccomp.Arch

	for _, a := range m.p.Arches {
		if _, ok := a.Syscall(name); ok {
			out = append(out, a)
		}
	}

	return out
}

// viaMux reports whether i386 reaches name only through a multiplexer.
func (m *marshaller) viaMux(name string) bool {
	if _, ok := multiplexed[name]; !ok || !slices.Contains(m.p.Arches, seccomp.ArchI386) {
		return false
	}

	_, ok := seccomp.ArchI386.Syscall(name)

	return !ok
}

func (m *marshaller) collect() error {
	for i, r := range m.p.Rules {
		if _, _, err := actionFields(r.Action); err != nil {
			return m.errorf(i, "%v", err)
		}

		names := []string{r.Syscall}

		if strings.HasPrefix(r.Syscall, "@") {
			var err error
			if names, err = seccomp.ExpandGroup(r.Syscall); err != nil {
				return fmt.Errorf("policy: marshal: rule %d: %w", i, err)
			}
		}

		arches := r.Arches
		if len(arches) == 0 {
			arches = m.p.Arches
		}

		conds := make([]marshalCond, len(r.Conds))
		for j, c := range r.Conds {
			conds[j] = marshalCond{arg: c.Arg, op: c.Op, w32: c.Width == 32, v: c.Value, v2: c.ValueTwo}
		}

		for _, name := range names {
			if err := m.add(i, name, r.Action, conds, arches); err != nil {
				return err
			}
		}
	}

	return nil
}

func (m *marshaller) add(rule int, name string, action seccomp.Action, conds []marshalCond, arches []seccomp.Arch) error {
	has := m.has(name)
	viaMux := m.viaMux(name)
	onMux := viaMux && slices.Contains(arches, seccomp.ArchI386)

	if len(has) == 0 {
		if onMux {
			return m.errorf(rule, "i386 reaches %s only through %s, and no other architecture of the policy has it", name, multiplexed[name])
		}

		return nil
	}

	if !onMux && !slices.ContainsFunc(arches, func(a seccomp.Arch) bool { return slices.Contains(has, a) }) {
		return nil
	}

	for _, c := range conds {
		if _, known, nargs := declaredWidth(name, int(c.arg)); known && int(c.arg) >= nargs {
			return m.errorf(rule, "%s has %d arguments, so it cannot test argument %d", name, nargs, c.arg)
		}
	}

	if _, muxed := multiplexed[name]; muxed && len(conds) > 0 && slices.Contains(arches, seccomp.ArchI386) {
		return m.errorf(rule, "i386 passes the arguments of %s through %s, behind a pointer, so a condition cannot apply to it; scope the rule to the other architectures", name, multiplexed[name])
	}

	key := callKey{name, action}

	c := m.calls[key]
	if c == nil {
		c = &callForms{rule: rule, wide: map[string]*form{}, mux: map[string]bool{}}
		m.calls[key] = c
	}

	for _, a := range arches {
		switch {
		case viaMux && a == seccomp.ArchI386:
			c.mux[condKey(normalize(conds, name, true))] = true
		case !slices.Contains(has, a):
		case is32bit(a):
			c.narrow = append(c.narrow, narrowForm{a, normalize(conds, name, true)})
		default:
			c.addWide(normalize(conds, name, false), a)
		}
	}

	return nil
}

func (c *callForms) addWide(conds []marshalCond, a seccomp.Arch) {
	k := condKey(conds)

	f := c.wide[k]
	if f == nil {
		f = &form{conds: conds, arches: map[seccomp.Arch]bool{}}
		c.wide[k] = f
	}

	f.arches[a] = true
}

// forms are the conditions of the call to write, with the 32-bit
// architectures joined to a form of the 64-bit ones where that form means
// the same to them.
func (c *callForms) forms(name string) []*form {
	keys := sortedKeys(c.wide)

	slices.SortStableFunc(keys, func(a, b string) int { return cmp.Compare(len(c.wide[b].arches), len(c.wide[a].arches)) })

	own := map[string]*form{}

	for _, n := range c.narrow {
		k := condKey(n.conds)

		i := slices.IndexFunc(keys, func(w string) bool {
			return fits32(c.wide[w].conds) && condKey(normalize(c.wide[w].conds, name, true)) == k
		})

		var f *form

		if i >= 0 {
			f = c.wide[keys[i]]
		} else if f = own[k]; f == nil {
			f = &form{conds: n.conds, arches: map[seccomp.Arch]bool{}}
			own[k] = f
		}

		f.arches[n.arch] = true
	}

	var out []*form

	for _, k := range sortedKeys(c.wide) {
		out = append(out, c.wide[k])
	}

	for _, k := range sortedKeys(own) {
		out = append(out, own[k])
	}

	return out
}

// argEntry is one entry of matchArgs.
type argEntry struct {
	arg    uint8
	op     seccomp.Op
	width  int // 0 to leave out
	values []uint64
	mask   uint64
}

// entries are the matchArgs of conditions. NotEqual conditions of one
// argument share an entry.
func entries(conds []marshalCond, name string) []argEntry {
	var out []argEntry

	for _, c := range conds {
		declared, _, _ := declaredWidth(name, int(c.arg))

		e := argEntry{arg: c.arg, op: c.op, values: []uint64{c.v}}

		switch {
		case c.w32 && declared != 32:
			e.width = 32
		case !c.w32 && declared == 32:
			e.width = 64
		}

		if c.op == seccomp.OpMaskedEqual {
			e.mask, e.values = c.v, []uint64{c.v2}
		}

		if n := len(out); c.op == seccomp.OpNotEqual && n > 0 && out[n-1].arg == e.arg && out[n-1].op == e.op && out[n-1].width == e.width {
			out[n-1].values = append(out[n-1].values, c.v)

			continue
		}

		out = append(out, e)
	}

	return out
}

// outRule is one rule of the document.
type outRule struct {
	action seccomp.Action
	scope  []seccomp.Arch // nil for every architecture
	args   []argEntry
	names  []string
}

func scopeKey(scope []seccomp.Arch) string {
	s := make([]string, len(scope))
	for i, a := range scope {
		s[i] = a.String()
	}

	return strings.Join(s, ",")
}

// written is a call of a form as it is written.
type written struct {
	name   string
	action seccomp.Action
	scope  []seccomp.Arch
	args   []argEntry
}

func (m *marshaller) calledForms() ([]written, error) {
	keys := make([]callKey, 0, len(m.calls))
	for k := range m.calls {
		keys = append(keys, k)
	}

	slices.SortFunc(keys, func(a, b callKey) int {
		return cmp.Or(cmp.Compare(a.name, b.name), cmp.Compare(a.action, b.action))
	})

	var out []written

	for _, k := range keys {
		c := m.calls[k]
		has := m.has(k.name)
		forms := c.forms(k.name)

		if m.viaMux(k.name) {
			// The rules that name no architecture are those i386 gets.
			unscoped := map[string]bool{}

			for _, f := range forms {
				if len(f.arches) == len(has) {
					unscoped[condKey(normalize(f.conds, k.name, true))] = true
				}
			}

			if !slices.Equal(sortedKeys(unscoped), sortedKeys(c.mux)) {
				return nil, m.errorf(c.rule, "i386 reaches %s through %s, and a rule for it reaches i386 exactly when it covers every other architecture that has the call",
					k.name, multiplexed[k.name])
			}
		}

		if err := m.checkDominated(k, c); err != nil {
			return nil, err
		}

		if err := m.checkPruned(k, c); err != nil {
			return nil, err
		}

		for _, f := range forms {
			var scope []seccomp.Arch
			if len(f.arches) < len(has) {
				for _, a := range has {
					if f.arches[a] {
						scope = append(scope, a)
					}
				}
			}

			out = append(out, written{k.name, k.action, scope, entries(f.conds, k.name)})
		}
	}

	return out, nil
}

// checkPruned fails for a rule that Compile drops because it says what the
// default says, when it stands for a call of a multiplexer: there it has to
// stay, to win over a less restrictive rule of the multiplexer.
func (m *marshaller) checkPruned(k callKey, c *callForms) error {
	if k.action != m.p.DefaultAction || !slices.Contains(m.p.Arches, seccomp.ArchI386) {
		return nil
	}

	mux, sub := multiplexed[k.name]
	if !sub {
		mux = k.name
	}

	if mux != "socketcall" && mux != "ipc" {
		return nil
	}

	for o := range m.calls {
		other, isSub := multiplexed[o.name]
		if !isSub {
			other = o.name
		}

		// Two sub-calls never match the same call.
		if other != mux || (sub && isSub) || o.name == k.name {
			continue
		}

		if seccomp.MoreRestrictive(o.action, m.p.DefaultAction) > 0 {
			return m.errorf(c.rule, "the rule says what the default says, but on i386 it has to win over a rule for %s", o.name)
		}
	}

	return nil
}

// checkDominated fails for a rule without conditions that i386 gets through
// a multiplexer and that Compile drops on another architecture, where a
// stricter rule covers it: the rule would then name architectures, and no
// longer reach i386.
func (m *marshaller) checkDominated(k callKey, c *callForms) error {
	if !m.viaMux(k.name) || len(c.mux) == 0 || k.action == m.p.DefaultAction {
		return nil
	}

	stricter := false

	for o, other := range m.calls {
		if o.name != k.name || seccomp.MoreRestrictive(o.action, k.action) >= 0 {
			continue
		}

		// A stricter rule that i386 gets too makes this one irrelevant.
		if len(other.mux) > 0 {
			return nil
		}

		stricter = stricter || other.unconditional()
	}

	if stricter {
		return m.errorf(c.rule, "i386 reaches %s through %s, and a stricter rule for other architectures would hide this one", k.name, multiplexed[k.name])
	}

	return nil
}

// unconditional reports whether a rule without conditions applies on some
// architecture.
func (c *callForms) unconditional() bool {
	return c.wide[condKey(nil)] != nil || slices.ContainsFunc(c.narrow, func(n narrowForm) bool { return len(n.conds) == 0 })
}

// rules are the rules of the document.
func (m *marshaller) rules(noGroups bool) ([]*yaml.Node, error) {
	calls, err := m.calledForms()
	if err != nil {
		return nil, err
	}

	// Equal conditions of one argument are one entry with several values.
	type equalKey struct {
		name, scope string
		action      seccomp.Action
		arg         uint8
		width       int
	}

	equal := map[equalKey]int{}

	var merged []written

	for _, w := range calls {
		if len(w.args) == 1 && w.args[0].op == seccomp.OpEqual {
			k := equalKey{w.name, scopeKey(w.scope), w.action, w.args[0].arg, w.args[0].width}

			if i, ok := equal[k]; ok && len(merged[i].args[0].values) < maxAlternatives {
				merged[i].args[0].values = append(merged[i].args[0].values, w.args[0].values...)

				continue
			}

			equal[k] = len(merged)
		}

		merged = append(merged, w)
	}

	rules := map[string]*outRule{}

	for _, w := range merged {
		for i := range w.args {
			slices.Sort(w.args[i].values)
		}

		k := fmt.Sprint(w.action, " ", scopeKey(w.scope), " ", w.args)

		r := rules[k]
		if r == nil {
			r = &outRule{action: w.action, scope: w.scope, args: w.args}
			rules[k] = r
		}

		r.names = append(r.names, w.name)
	}

	if !noGroups {
		m.compress(rules, merged)
	}

	list := make([]*outRule, 0, len(rules))
	for _, k := range sortedKeys(rules) {
		r := rules[k]
		slices.Sort(r.names)
		r.names = slices.Compact(r.names)
		list = append(list, r)
	}

	slices.SortStableFunc(list, func(a, b *outRule) int {
		conditional := func(r *outRule) int {
			return min(len(r.args), 1)
		}

		return cmp.Or(seccomp.MoreRestrictive(a.action, b.action), cmp.Compare(conditional(a), conditional(b)),
			cmp.Compare(scopeKey(a.scope), scopeKey(b.scope)), cmp.Compare(a.names[0], b.names[0]))
	})

	out := make([]*yaml.Node, len(list))
	for i, r := range list {
		out[i] = ruleNode(r)
	}

	return out, nil
}

// compress replaces names by groups in the rules without conditions. A
// group is used when all its members that the architectures have are in the
// rule and have no other rule.
func (m *marshaller) compress(rules map[string]*outRule, calls []written) {
	uses := map[string]int{}
	for _, w := range calls {
		if len(w.args) > 0 {
			uses[w.name] += 2 // a conditional rule rules out groups
		} else {
			uses[w.name]++
		}
	}

	members := map[string][]string{}

	for _, g := range builtinGroupNames() {
		names, err := Expand(g)
		if err != nil {
			continue
		}

		members[g] = slices.DeleteFunc(names, func(n string) bool { return len(m.has(n)) == 0 })
	}

	for _, k := range sortedKeys(rules) {
		r := rules[k]
		if len(r.args) > 0 {
			continue
		}

		left := map[string]bool{}
		for _, n := range r.names {
			left[n] = true
		}

		in := func(n string) bool { return uses[n] == 1 && slices.Contains(r.names, n) }

		var usable []string

		for _, g := range sortedKeys(members) {
			if len(members[g]) > 0 && !slices.ContainsFunc(members[g], func(n string) bool { return !in(n) }) {
				usable = append(usable, g)
			}
		}

		var chosen []string

		for {
			best, size := "", 1

			for _, g := range usable {
				n := 0
				for _, name := range members[g] {
					if left[name] {
						n++
					}
				}

				if n > size {
					best, size = g, n
				}
			}

			if best == "" {
				break
			}

			chosen = append(chosen, "@"+best)

			for _, name := range members[best] {
				delete(left, name)
			}
		}

		r.names = append(chosen, sortedKeys(left)...)
	}
}

var languageOps = map[seccomp.Op]string{
	seccomp.OpEqual:        opEqual,
	seccomp.OpNotEqual:     opNotEqual,
	seccomp.OpGreaterThan:  opGreaterThan,
	seccomp.OpLessThan:     opLessThan,
	seccomp.OpGreaterEqual: opGreaterEqual,
	seccomp.OpLessEqual:    opLessEqual,
	seccomp.OpMaskedEqual:  opMaskedEqual,
}

func ruleNode(r *outRule) *yaml.Node {
	names := make([]*yaml.Node, len(r.names))
	width := 0

	for i, n := range r.names {
		names[i] = yamlString(n)
		if strings.HasPrefix(n, "@") {
			names[i].Style = yaml.DoubleQuotedStyle
		}

		width += len(n) + 2
	}

	list := yamlSeq(names)
	if width <= 80 {
		list.Style = yaml.FlowStyle
	}

	out := yamlMap().add("syscalls", list)

	if len(r.args) > 0 {
		args := make([]*yaml.Node, len(r.args))

		for i, e := range r.args {
			values := make([]*yaml.Node, len(e.values))
			for j, v := range e.values {
				values[j] = yamlValue(v, e.op == seccomp.OpMaskedEqual)
			}

			a := yamlMap().
				add("index", yamlInt(uint64(e.arg))).
				add("operator", yamlString(languageOps[e.op])).
				add("values", yamlFlow(values))

			if e.op == seccomp.OpMaskedEqual {
				a.add("mask", yamlValue(e.mask, true))
			}

			if e.width != 0 {
				a.add("width", yamlInt(uint64(e.width)))
			}

			args[i] = a.node
		}

		out.add("matchArgs", yamlSeq(args))
	}

	name, args, _ := actionFields(r.action)
	out.add("action", yamlString(name))

	if args.errno != nil {
		out.add("argError", args.errno)
	}

	if args.allowZero {
		out.add("allowZero", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"})
	}

	if args.message != nil {
		out.add("argMessage", args.message)
	}

	if r.scope != nil {
		arches := make([]*yaml.Node, len(r.scope))
		for i, a := range r.scope {
			arches[i] = yamlString(a.String())
		}

		out.add("architectures", yamlFlow(arches))
	}

	return out.node
}

type yamlMapping struct{ node *yaml.Node }

func yamlMap() yamlMapping {
	return yamlMapping{&yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}}
}

func (m yamlMapping) add(key string, value *yaml.Node) yamlMapping {
	m.node.Content = append(m.node.Content, yamlString(key), value)

	return m
}

func yamlSeq(items []*yaml.Node) *yaml.Node {
	return &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: items}
}

func yamlFlow(items []*yaml.Node) *yaml.Node {
	n := yamlSeq(items)
	n.Style = yaml.FlowStyle

	return n
}

func yamlString(s string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s}
}

func yamlInt(v uint64) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.FormatUint(v, 10)}
}

// yamlValue writes a value of a condition: in hex for a mask and for a
// large number.
func yamlValue(v uint64, bits bool) *yaml.Node {
	if !bits && v < 1<<16 {
		return yamlInt(v)
	}

	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: "0x" + strconv.FormatUint(v, 16)}
}
