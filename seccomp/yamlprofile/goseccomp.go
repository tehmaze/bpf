package yamlprofile

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/tehmaze/bpf/seccomp"
)

// GoSeccompOptions tunes [ParseGoSeccomp].
type GoSeccompOptions struct {
	// Arch is the architecture the policy is for. go-seccomp-bpf has no
	// such field: it takes the architecture of the running process and
	// builds a filter for that one only. Required; the library supports
	// [seccomp.ArchI386], [seccomp.ArchX86_64], [seccomp.ArchARM] and
	// [seccomp.ArchAARCH64].
	Arch seccomp.Arch
}

// GoSeccompEncodeOptions tunes [MarshalGoSeccomp].
type GoSeccompEncodeOptions struct {
	// Bare writes the policy fields at the top level, the form of the
	// yaml struct tags of the library's Policy type. The default wraps
	// them in a "seccomp" key, the form its sandbox example reads through
	// go-ucfg.
	Bare bool
}

// goOps maps the operation names of go-seccomp-bpf, matched case
// insensitively as its Operation.Unpack does, to a canonical spelling.
var goOps = []string{"Equal", "NotEqual", "GreaterThan", "LessThan", "GreaterOrEqual", "LessOrEqual", "BitsSet", "BitsNotSet"}

// goActions maps the action names of go-seccomp-bpf, matched case
// insensitively, to a [seccomp.Action]. "errno" is ERRNO(EPERM), as the
// library's assembler makes it.
var goActions = map[string]seccomp.Action{
	"kill_thread":  seccomp.ActKillThread,
	"kill_process": seccomp.ActKillProcess,
	"trap":         seccomp.ActTrap,
	"errno":        seccomp.ActErrno(1),
	"trace":        seccomp.ActTrace(0),
	"log":          seccomp.ActLog,
	"allow":        seccomp.ActAllow,
}

// goMaxAlternatives bounds the rules one syscall entry of a first-match
// policy may expand to when earlier entries have to be carved out of it.
const goMaxAlternatives = 256

// ErrTooComplex is wrapped by the error [ParseGoSeccomp] returns for a
// policy whose first-match semantics need more than 256 rules per syscall to
// say with most-restrictive-wins rules.
var ErrTooComplex = errors.New("yamlprofile: policy is too complex to express")

// ParseGoSeccomp reads the YAML policy of github.com/elastic/go-seccomp-bpf:
// a default_action and a list of syscall groups, each with an action and
// "names" or "names_with_args". The policy may sit under a top-level
// "seccomp" key (the form of the library's examples) or at the top level.
// A condition's "argument" (the config name) may also be spelled "position"
// (its yaml and json tag); action and operation names are case insensitive.
//
// # Semantics
//
// go-seccomp-bpf evaluates the groups in order and the first group that
// matches the call decides; a seccomp.Policy lets the most restrictive match
// win. ParseGoSeccomp makes the two agree: an entry that an earlier entry
// with a less restrictive action covers is cut down to the calls the earlier
// one does not match, which turns an unconditional earlier entry into "drop
// this rule" and a conditional one into negated conditions (the complement
// of a masked equality takes one rule per mask bit). A policy that needs more
// than 256 rules for one entry fails with [ErrTooComplex].
//
// The library builds its filter for the architecture of the process only.
// Calls from other architectures get the default action, so the result has
// BadArchAction equal to DefaultAction and Arches of just opts.Arch. On
// x86_64 the library also fails the x32 ABI (syscall numbers with bit 30
// set) with ERRNO(ENOSYS); the result does not model that, as a Policy
// has no such rule.
//
// The action "errno" is ERRNO(EPERM) and "trace" carries message 0. Of the
// library's checks, an unknown syscall name for the architecture, a name
// listed twice in one group and a name with and without arguments in one
// group are errors, as they are there. The conditions compare all 64 bits
// on every architecture, which differs from a Policy on the 32-bit ones: a
// value above 32 bits is rejected there.
func ParseGoSeccomp(data []byte, opts GoSeccompOptions) (*seccomp.Policy, error) {
	if _, ok := goArches[opts.Arch]; !ok {
		return nil, fmt.Errorf("yamlprofile: go-seccomp-bpf has no tables for %v", opts.Arch)
	}
	docs, err := documents(data)
	if err != nil {
		return nil, err
	}
	switch {
	case len(docs) == 0:
		return nil, &Error{Msg: "no YAML document"}
	case len(docs) > 1:
		return nil, errAt(docs[1], "", "more than one document")
	}
	root, err := newObject(docs[0], "", "seccomp", "default_action", "syscalls")
	if err != nil {
		return nil, err
	}
	pol := root
	if n := root.get("seccomp"); n != nil {
		if root.get("default_action") != nil || root.get("syscalls") != nil {
			return nil, errAt(root.keys["seccomp"], "seccomp", "policy fields next to a seccomp key")
		}
		if pol, err = newObject(n, "seccomp", "default_action", "syscalls", "no_new_privs", "flag"); err != nil {
			return nil, err
		}
	}
	name, err := pol.str("default_action")
	if err != nil {
		return nil, err
	}
	def, ok := goActions[strings.ToLower(name)]
	if !ok {
		return nil, errAt(valueOrDoc(pol, "default_action"), pol.at("default_action"), "invalid default_action %q", name)
	}
	groups, err := pol.list("syscalls")
	if err != nil {
		return nil, err
	}
	if len(groups) == 0 {
		return nil, errAt(pol.node, pol.at("syscalls"), "syscalls must not be empty")
	}

	p := &seccomp.Policy{DefaultAction: def, BadArchAction: def, Arches: []seccomp.Arch{opts.Arch}}
	d := &goDecoder{arch: opts.Arch, earlier: map[string][]goRegion{}}
	for i, g := range groups {
		if err := d.group(g, fmt.Sprintf("%s[%d]", pol.at("syscalls"), i), p); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// goArches are the architectures go-seccomp-bpf has tables for.
var goArches = map[seccomp.Arch]bool{
	seccomp.ArchI386: true, seccomp.ArchX86_64: true, seccomp.ArchARM: true, seccomp.ArchAARCH64: true,
}

// dnf is a disjunction of conjunctions of conditions: the calls matched by
// any of its conjunctions. The empty conjunction is "always", the empty
// disjunction "never".
type dnf [][]seccomp.Cond

// goRegion is the set of calls one entry matches, and its action.
type goRegion struct {
	action seccomp.Action
	calls  dnf
}

type goDecoder struct {
	arch seccomp.Arch

	// earlier holds, per syscall name, the entries seen so far, in order.
	earlier map[string][]goRegion
}

func (d *goDecoder) group(n *yaml.Node, path string, p *seccomp.Policy) error {
	o, err := newObject(n, path, "names", "names_with_args", "action")
	if err != nil {
		return err
	}
	an, err := o.str("action")
	if err != nil {
		return err
	}
	action, ok := goActions[strings.ToLower(an)]
	if !ok {
		return errAt(valueOrDoc(o, "action"), o.at("action"), "invalid action %q", an)
	}
	names, err := o.strList("names")
	if err != nil {
		return err
	}
	type entry struct {
		name  string
		calls dnf
		at    *yaml.Node
	}
	var entries []entry
	seen := map[string]bool{}
	nameNodes, _ := o.list("names")
	for i, name := range names {
		at := o.get("names")
		if i < len(nameNodes) {
			at = nameNodes[i]
		}
		if _, ok := d.arch.Syscall(name); !ok {
			return errAt(at, fmt.Sprintf("%s[%d]", o.at("names"), i), "unknown syscall %q for %v", name, d.arch)
		}
		if seen[name] {
			return errAt(at, fmt.Sprintf("%s[%d]", o.at("names"), i), "duplicate syscall %q", name)
		}
		seen[name] = true
		entries = append(entries, entry{name: name, calls: dnf{nil}, at: at})
	}
	conds, err := o.list("names_with_args")
	if err != nil {
		return err
	}
	byName := map[string]int{}
	for i, c := range conds {
		cpath := fmt.Sprintf("%s[%d]", o.at("names_with_args"), i)
		co, err := newObject(c, cpath, "name", "arguments")
		if err != nil {
			return err
		}
		name, err := co.str("name")
		if err != nil {
			return err
		}
		if name == "" {
			return errAt(c, co.at("name"), "missing name")
		}
		at := valueOrDoc(co, "name")
		if _, ok := d.arch.Syscall(name); !ok {
			return errAt(at, co.at("name"), "unknown syscall %q for %v", name, d.arch)
		}
		if seen[name] && byName[name] == 0 {
			return errAt(at, co.at("name"), "found conditional and unconditional check: %s", name)
		}
		alts, err := d.arguments(co)
		if err != nil {
			return err
		}
		if j, ok := byName[name]; ok {
			entries[j-1].calls = append(entries[j-1].calls, alts...)
			continue
		}
		seen[name] = true
		entries = append(entries, entry{name: name, calls: alts, at: at})
		byName[name] = len(entries)
	}

	for _, e := range entries {
		region := goRegion{action: action, calls: e.calls}
		fired := e.calls
		for _, prev := range d.earlier[e.name] {
			// Where an earlier, less restrictive entry matches, it decides.
			if seccomp.MoreRestrictive(prev.action, action) > 0 {
				var err error
				if fired, err = minus(fired, prev.calls); err != nil {
					return wrapAt(e.at, path, fmt.Errorf("%w: %s: %w", ErrTooComplex, e.name, err))
				}
			}
		}
		for _, conj := range fired {
			p.Rules = append(p.Rules, seccomp.Rule{Syscall: e.name, Action: action, Conds: slices.Clone(conj)})
		}
		d.earlier[e.name] = append(d.earlier[e.name], region)
	}
	return nil
}

// arguments reads the arguments of a names_with_args entry as the calls it
// matches: the conjunction of its conditions, each possibly a disjunction.
func (d *goDecoder) arguments(o *object) (dnf, error) {
	items, err := o.list("arguments")
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, errAt(o.node, o.at("arguments"), "a condition list needs arguments")
	}
	calls := dnf{nil}
	for i, it := range items {
		path := fmt.Sprintf("%s[%d]", o.at("arguments"), i)
		ao, err := newObject(it, path, "argument", "position", "operation", "value")
		if err != nil {
			return nil, err
		}
		if ao.get("argument") != nil && ao.get("position") != nil {
			return nil, errAt(ao.keys["position"], ao.at("position"), "both argument and position given")
		}
		key := "argument"
		if ao.get("position") != nil {
			key = "position"
		}
		var arg uint64
		if v := ao.get(key); v != nil {
			if arg, err = smallUint(v, ao.at(key), 5); err != nil {
				return nil, err
			}
		}
		opName, err := ao.str("operation")
		if err != nil {
			return nil, err
		}
		op := ""
		for _, n := range goOps {
			if strings.EqualFold(n, opName) {
				op = n
			}
		}
		if op == "" {
			return nil, errAt(valueOrDoc(ao, "operation"), ao.at("operation"), "invalid operation %q", opName)
		}
		val, _, err := ao.uintField("value")
		if err != nil {
			return nil, err
		}
		if d.arch == seccomp.ArchI386 || d.arch == seccomp.ArchARM {
			if val>>32 != 0 {
				return nil, errAt(valueOrDoc(ao, "value"), ao.at("value"), "value %#x does not fit a 32-bit argument", val)
			}
		}
		alts := goCondition(uint8(arg), op, val)
		next := make(dnf, 0, len(calls)*max(1, len(alts)))
		for _, c := range calls {
			for _, a := range alts {
				next = append(next, append(slices.Clone(c), a...))
			}
		}
		if len(next) > goMaxAlternatives {
			return nil, wrapAt(it, path, fmt.Errorf("%w: more than %d alternatives", ErrTooComplex, goMaxAlternatives))
		}
		calls = next
	}
	return calls, nil
}

// goCondition translates one go-seccomp-bpf condition into the calls it
// matches, as a disjunction of condition lists.
func goCondition(arg uint8, op string, v uint64) dnf {
	c := func(o seccomp.Op, val, two uint64) dnf {
		return dnf{{{Arg: arg, Op: o, Value: val, ValueTwo: two}}}
	}
	switch op {
	case "Equal":
		return c(seccomp.OpEqual, v, 0)
	case "NotEqual":
		return c(seccomp.OpNotEqual, v, 0)
	case "GreaterThan":
		return c(seccomp.OpGreaterThan, v, 0)
	case "LessThan":
		return c(seccomp.OpLessThan, v, 0)
	case "GreaterOrEqual":
		return c(seccomp.OpGreaterEqual, v, 0)
	case "LessOrEqual":
		return c(seccomp.OpLessEqual, v, 0)
	case "BitsNotSet":
		// arg & v == 0
		if v == 0 {
			return dnf{nil}
		}
		return c(seccomp.OpMaskedEqual, v, 0)
	}
	// BitsSet: arg & v != 0, any one bit of v.
	var out dnf
	for b := range 64 {
		if v>>b&1 != 0 {
			bit := uint64(1) << b
			out = append(out, []seccomp.Cond{{Arg: arg, Op: seccomp.OpMaskedEqual, Value: bit, ValueTwo: bit}})
		}
	}
	return out
}

// minus returns the calls of r that none of the calls of e matches.
func minus(r, e dnf) (dnf, error) {
	for _, conj := range e {
		// not (c1 and c2 ...) is (not c1) or (not c2) ...
		var alts []seccomp.Cond
		for _, c := range conj {
			alts = append(alts, negate(c)...)
		}
		next := make(dnf, 0, len(r)*len(alts))
		for _, x := range r {
			for _, a := range alts {
				next = append(next, append(slices.Clone(x), a))
			}
		}
		if len(next) > goMaxAlternatives {
			return nil, fmt.Errorf("more than %d alternatives", goMaxAlternatives)
		}
		r = next
		if len(r) == 0 {
			break
		}
	}
	return r, nil
}

// negate returns the conditions one of which holds exactly when c does not.
// The complement of a masked equality is a disjunction with one condition
// per bit of the mask; an always-true condition has none.
func negate(c seccomp.Cond) []seccomp.Cond {
	flip := map[seccomp.Op]seccomp.Op{
		seccomp.OpEqual: seccomp.OpNotEqual, seccomp.OpNotEqual: seccomp.OpEqual,
		seccomp.OpGreaterThan: seccomp.OpLessEqual, seccomp.OpLessEqual: seccomp.OpGreaterThan,
		seccomp.OpLessThan: seccomp.OpGreaterEqual, seccomp.OpGreaterEqual: seccomp.OpLessThan,
	}
	if o, ok := flip[c.Op]; ok {
		return []seccomp.Cond{{Arg: c.Arg, Op: o, Value: c.Value}}
	}
	// arg & mask != want: some bit of the mask differs.
	want := c.ValueTwo & c.Value
	var out []seccomp.Cond
	for b := range 64 {
		bit := uint64(1) << b
		if c.Value&bit == 0 {
			continue
		}
		two := bit
		if want&bit != 0 {
			two = 0
		}
		out = append(out, seccomp.Cond{Arg: c.Arg, Op: seccomp.OpMaskedEqual, Value: bit, ValueTwo: two})
	}
	return out
}
