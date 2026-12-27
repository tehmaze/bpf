package policy

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"maps"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/tehmaze/bpf/cbpf"
	"github.com/tehmaze/bpf/seccomp"
)

// digestRE is the shape of a digest pin: an algorithm, a colon and
// lower-case hex.
var digestRE = regexp.MustCompile(`^([a-z0-9][a-z0-9-]*):([0-9a-f]+)$`)

// digestAlgorithm is the algorithm of the content hash that lint, the
// manifest and the systemd header report.
const digestAlgorithm = "sha256"

// digestAlgorithms are the algorithms a digest pin may use.
var digestAlgorithms = map[string]func([]byte) []byte{
	"sha256": func(b []byte) []byte { s := sha256.Sum256(b); return s[:] },
	"sha384": func(b []byte) []byte { s := sha512.Sum384(b); return s[:] },
	"sha512": func(b []byte) []byte { s := sha512.Sum512(b); return s[:] },
}

// layerRef is one policy stacked under a document: an entry of spec.extends,
// or a policy such an entry extends in turn.
type layerRef struct {
	// name is BuiltinPrefix and the baseline, or the path of the file.
	name string

	// chk is the layer checked for the target of the document.
	chk *checker

	// entry is the entry of spec.extends of the checked document that the
	// layer comes from.
	entry int

	// drops are the drops of the documents above the layer that apply to it.
	drops []*dropSpec
}

// dropSpec is the drop list of one entry of spec.extends.
type dropSpec struct {
	// owner is the document the entry is in, path the entry.
	owner *Document
	path  string

	// names are the calls the list selects.
	names nameSet
}

// resolveLayers reads the layers of spec.extends, checks each for the
// target of the document, and flattens them in the order they are
// installed. chain holds the layers above the document, to find cycles.
func (c *checker) resolveLayers(override Target, chain []string) {
	d := c.doc
	self := layerKey(d)

	for i := range d.Spec.Extends {
		e := &d.Spec.Extends[i]
		base := fmt.Sprintf("spec.extends[%d]", i)

		ld, name, key := c.loadLayer(e, base)
		if ld == nil {
			continue
		}

		pins := c.digestPins(e, base)

		if slices.Contains(chain, key) || key == self {
			cyc := append(slices.Clone(chain), self, key)
			if i := slices.Index(cyc, key); i >= 0 {
				cyc = cyc[i:]
			}

			for i, k := range cyc {
				cyc[i] = displayKey(k)
			}

			c.diag(SeverityError, CodeLayerCycle, base, "", "layer cycle: %s", strings.Join(cyc, " -> "))

			continue
		}

		if !c.sameArches(ld, override) {
			var mine, theirs []string
			for _, a := range c.t.arches {
				mine = append(mine, a.String())
			}

			theirs = ld.Spec.Target.Architectures

			c.diag(SeverityError, CodeLayerArches, base, "",
				"layer %s targets the architectures %s, this policy %s: layers must have the same architectures",
				name, strings.Join(theirs, ", "), strings.Join(mine, ", "))

			continue
		}

		lc := ld.checkWith(c.layerTarget(), append(slices.Clone(chain), self))

		if lc.diags.HasErrors() {
			c.diags = append(c.diags, lc.diags.Errors()...)

			continue
		}

		// The drops of the entry, written in this document.
		var drop *dropSpec

		if _, written := d.pos[base+".drop"]; written && len(e.Drop) == 0 {
			c.selectors(e.Drop, base+".drop", "") // reports the empty list
		}

		if len(e.Drop) > 0 {
			c.selectors(e.Drop, base+".drop", "")

			ex := &expander{user: c.user, systemd: c.sdRelease}
			drop = &dropSpec{owner: d, path: base + ".drop", names: ex.eval(e.Drop, true)}

			c.dropEffect(e, base, name, append(slices.Clone(lc.layers), &layerRef{name: name, chk: lc}))
		}

		for j, pin := range pins {
			alg, _, _ := strings.Cut(pin, ":")
			if got, err := layerDigest(ld, name, alg); err == nil && got != pin {
				advice := "the file changed since it was pinned; check the change, then update the pin"
				if strings.HasPrefix(name, BuiltinPrefix) {
					advice = "its content changed; read the changelog entries for " + strings.TrimPrefix(name, BuiltinPrefix) + ", then update the pin"
				}

				c.diag(SeverityError, CodeDigest, fmt.Sprintf("%s.digest[%d]", base, j), "",
					"%s has the digest %s, not %s as pinned: %s", name, got, pin, advice)
			}
		}

		for _, sub := range lc.layers {
			cp := *sub
			cp.entry = i
			cp.drops = slices.Clone(sub.drops)

			if drop != nil {
				cp.drops = append(cp.drops, drop)
			}

			c.layers = append(c.layers, &cp)
		}

		ref := &layerRef{name: name, chk: lc, entry: i}
		if drop != nil {
			ref.drops = []*dropSpec{drop}
		}

		c.layers = append(c.layers, ref)
	}
}

// displayKey writes the key of a layer as a path relative to the working
// directory where it can.
func displayKey(k string) string {
	if !filepath.IsAbs(k) {
		return k
	}

	if wd, err := filepath.Abs("."); err == nil {
		if rel, err := filepath.Rel(wd, k); err == nil {
			return rel
		}
	}

	return k
}

// layerKey identifies a document in a chain of layers.
func layerKey(d *Document) string {
	if strings.HasPrefix(d.file, BuiltinPrefix) || d.file == "" {
		return d.file
	}

	if abs, err := filepath.Abs(d.file); err == nil {
		return abs
	}

	return d.file
}

// loadLayer reads the policy an entry of spec.extends names. It returns its
// document, its name and its key in a chain, or nil after reporting why it
// cannot.
func (c *checker) loadLayer(e *Extends, base string) (ld *Document, name, key string) {
	d := c.doc

	var f *File

	switch {
	case (e.Builtin == "") == (e.Path == ""):
		c.diag(SeverityError, CodeExtends, base, "", "an entry of extends names one policy: either builtin or path")

		return nil, "", ""
	case e.Builtin != "":
		name = BuiltinPrefix + e.Builtin

		var err error
		if f, err = Builtin(e.Builtin); err != nil {
			c.diag(SeverityError, CodeExtends, base+".builtin", "", "%v", strings.TrimPrefix(err.Error(), "policy: "))

			return nil, "", ""
		}

		key = name
	default:
		if strings.HasPrefix(d.file, BuiltinPrefix) {
			c.diag(SeverityError, CodeExtends, base+".path", "", "a built-in policy can only extend other built-in policies")

			return nil, "", ""
		}

		name = e.Path
		if !filepath.IsAbs(name) {
			name = filepath.Join(filepath.Dir(d.file), name)
		}

		var err error
		if f, err = ParseFile(name, ParseOptions{}); err != nil {
			c.diag(SeverityError, CodeExtends, base+".path", "", "%s", strings.ReplaceAll(strings.TrimSpace(err.Error()), "\n", "; "))

			return nil, "", ""
		}

		key = name
		if abs, err := filepath.Abs(name); err == nil {
			key = abs
		}
	}

	if len(f.Documents) != 1 {
		c.diag(SeverityError, CodeExtends, base, "", "%s holds %d policies; a layer is a file with one", name, len(f.Documents))

		return nil, "", ""
	}

	return f.Documents[0], name, key
}

// sameArches reports whether a layer may stack under the document: its
// target.architectures, when it sets them and no override does, are those
// of the document.
func (c *checker) sameArches(ld *Document, override Target) bool {
	if len(override.Architectures) > 0 || len(ld.Spec.Target.Architectures) == 0 {
		return true
	}

	var theirs []seccomp.Arch

	for _, n := range ld.Spec.Target.Architectures {
		a, err := seccomp.ParseArch(n)
		if err != nil {
			return true // the layer reports it
		}

		if !slices.Contains(theirs, a) {
			theirs = append(theirs, a)
		}
	}

	if len(theirs) != len(c.t.arches) {
		return false
	}

	for _, a := range theirs {
		if !slices.Contains(c.t.arches, a) {
			return false
		}
	}

	return true
}

// layerTarget is the target a layer is checked for: the architectures,
// kernel and action fallback of the document.
func (c *checker) layerTarget() Target {
	var t Target

	for _, a := range c.t.arches {
		t.Architectures = append(t.Architectures, a.String())
	}

	switch {
	case c.t.features != nil:
		t.Profile = c.t.features.Name()
	case !c.t.kernel.IsZero():
		t.Kernel = c.t.kernel.String()
	}

	t.ActionFallback = fallbackName(c.t.fallback)

	return t
}

// dropEffect reports each selector of a drop list that drops no call on
// which the layers of the entry have a verdict other than Allow.
func (c *checker) dropEffect(e *Extends, base, name string, refs []*layerRef) {
	tabs := make([]*table, len(refs))
	for i, r := range refs {
		tabs[i] = r.table()
	}

	ex := &expander{user: c.user, systemd: c.sdRelease}

	for j, s := range e.Drop {
		sel, ok := parseSelector(s)
		if !ok || sel.neg {
			continue
		}

		names := ex.eval([]string{s}, true)
		if len(names) == 0 {
			continue // an empty group: the selector check reports what it can
		}

		effect := false

		for n, explicit := range names {
			for i, tab := range tabs {
				for _, a := range c.t.arches {
					if refs[i].chk.t.presentOn(a, n, explicit) && tab.restricts(a, n) {
						effect = true
					}
				}
			}
		}

		if !effect {
			c.diag(SeverityError, CodeDropNoEffect, fmt.Sprintf("%s.drop[%d]", base, j), "",
				"drop %s has no effect: %s allows %s on every target architecture already", s, name, map[bool]string{true: "every call of the group", false: "the call"}[sel.group])
		}
	}
}

// restricts reports whether the verdict of the table for the call on a is
// something other than Allow for some arguments.
func (tab *table) restricts(a seccomp.Arch, name string) bool {
	list := tab.final[a][name]
	if len(list) == 0 {
		return tab.def != seccomp.ActAllow
	}

	always := false

	for _, x := range list {
		if x.action != seccomp.ActAllow {
			return true
		}

		if x.alts == nil {
			always = true
		}
	}

	return !always && tab.def != seccomp.ActAllow
}

// table is the verdict table of the layer, with its drops.
func (r *layerRef) table() *table {
	tab := r.chk.tabulate()

	for _, d := range r.drops {
		src := &Source{Index: -1, Pos: d.owner.lookup(d.path), Layer: r.name, Drop: true}

		for _, a := range r.chk.t.arches {
			for n, explicit := range d.names {
				if !r.chk.t.presentOn(a, n, explicit) {
					continue
				}

				if tab.def == seccomp.ActAllow {
					delete(tab.final[a], n)
				} else {
					tab.final[a][n] = []contrib{{action: seccomp.ActAllow, rule: -1, src: src}}
				}
			}
		}
	}

	return tab
}

// dropped lists the calls the drops of the layer name, sorted.
func (r *layerRef) dropped() []string {
	set := map[string]bool{}

	for _, d := range r.drops {
		for n := range d.names {
			set[n] = true
		}
	}

	return sortedKeys(set)
}

// stack compiles every layer and merges the layers with the policy of the
// document into out.
func (c *checker) stack(out *Compiled) error {
	pols := make([]*seccomp.Policy, 0, len(c.layers)+1)
	srcs := make([][]Source, 0, len(c.layers)+1)

	for _, r := range c.layers {
		tab := r.table()

		p, src := r.chk.build(tab)
		out.tables = append(out.tables, tab)

		for i := range src {
			src[i].Layer = r.name
		}

		digest, err := documentDigest(r.chk.doc, r.name)
		if err != nil {
			return err
		}

		out.Layers = append(out.Layers, Layer{
			Name: r.name, Policy: r.chk.doc.Metadata.Name, Digest: digest, Dropped: r.dropped(), Compiled: p,
		})

		pols = append(pols, p)
		srcs = append(srcs, src)
	}

	pols = append(pols, out.Policy)
	srcs = append(srcs, out.Sources)

	st, err := seccomp.Stack(pols...)
	if err != nil {
		return fmt.Errorf("policy: %s: %w", c.doc.Metadata.Name, err)
	}

	names := make([]string, len(pols))
	docs := make([]*Document, len(pols))

	for i, r := range c.layers {
		names[i], docs[i] = r.name, r.chk.doc
	}

	docs[len(pols)-1] = c.doc

	out.Sources = make([]Source, len(st.Rules))
	for i, r := range st.Rules {
		out.Sources[i] = attribute(r, pols, srcs, names, docs)
	}

	out.Policy = st
	out.Arches = st.Arches
	out.parts = pols
	out.partSrc = srcs
	out.partNames = names
	out.partDocs = docs

	return nil
}

// attribute finds the rule of a layer that a stacked rule comes from: the
// newest layer with a rule for the call, the action and conditions the
// stacked rule keeps; else the default action of the newest layer whose
// default is the action.
func attribute(r seccomp.Rule, pols []*seccomp.Policy, srcs [][]Source, names []string, docs []*Document) Source {
	for i := len(pols) - 1; i >= 0; i-- {
		for j, lr := range pols[i].Rules {
			if lr.Syscall == r.Syscall && lr.Action == r.Action && condsWithin(lr.Conds, r.Conds) && archesMeet(lr.Arches, r.Arches) {
				return srcs[i][j]
			}
		}
	}

	for i := len(pols) - 1; i >= 0; i-- {
		if pols[i].DefaultAction == r.Action {
			return Source{Index: -1, Pos: docs[i].lookup("spec.defaultAction"), Layer: names[i]}
		}
	}

	return Source{Index: -1}
}

// condsWithin reports whether every condition of sub is among those of all.
func condsWithin(sub, all []seccomp.Cond) bool {
	norm := func(c seccomp.Cond) seccomp.Cond {
		if c.Width == 64 {
			c.Width = 0
		}

		if c.Op == seccomp.OpMaskedEqual {
			c.ValueTwo &= c.Value
		} else {
			c.ValueTwo = 0
		}

		return c
	}

	for _, x := range sub {
		if !slices.ContainsFunc(all, func(y seccomp.Cond) bool { return norm(x) == norm(y) }) {
			return false
		}
	}

	return true
}

// archesMeet reports whether two rule architecture filters share an
// architecture; nil stands for all.
func archesMeet(a, b []seccomp.Arch) bool {
	if len(a) == 0 || len(b) == 0 {
		return true
	}

	return slices.ContainsFunc(a, func(x seccomp.Arch) bool { return slices.Contains(b, x) })
}

// digestPins checks the digest pins of an entry of spec.extends and returns
// those of a known algorithm, well formed: SP1064 for a malformed pin, a
// hash of the wrong length, two pins of one algorithm or a list with no known
// algorithm, and the warning SP2033 for an algorithm this release does not
// know.
func (c *checker) digestPins(e *Extends, base string) []string {
	var (
		pins    []string
		seen    = map[string]bool{}
		unknown = 0
	)

	for j, pin := range e.Digest {
		path := fmt.Sprintf("%s.digest[%d]", base, j)

		m := digestRE.FindStringSubmatch(pin)
		if m == nil {
			c.diag(SeverityError, CodeDigest, path, "", "digest %q must be an algorithm, a colon and the lower-case hex hash, such as sha256:<64 hex digits>", pin)

			continue
		}

		alg, sum := m[1], m[2]
		if seen[alg] {
			c.diag(SeverityError, CodeDigest, path, "", "two %s digests: a pin has one digest per algorithm", alg)

			continue
		}

		seen[alg] = true

		hash, ok := digestAlgorithms[alg]
		if !ok {
			unknown++

			c.diag(SeverityWarning, CodeDigestAlgorithm, path, "", "digest algorithm %q is not known to this release (it knows %s); the layer is checked with the other digests", alg, strings.Join(slices.Sorted(maps.Keys(digestAlgorithms)), ", "))

			continue
		}

		if want := 2 * len(hash(nil)); len(sum) != want {
			c.diag(SeverityError, CodeDigest, path, "", "a %s digest has %d hex digits, not %d", alg, len(sum), want)

			continue
		}

		pins = append(pins, pin)
	}

	if len(pins) == 0 && unknown > 0 && unknown == len(e.Digest) {
		c.diag(SeverityError, CodeDigest, base+".digest", "", "no digest of an algorithm this release knows (%s): the pin would check nothing", strings.Join(slices.Sorted(maps.Keys(digestAlgorithms)), ", "))
	}

	return pins
}

var builtinCanonical sync.Map // name -> canonical expansion

// layerDigest is the content hash of a document with an algorithm of
// digestAlgorithms: the algorithm, a colon and the hex hash of its canonical
// expansion. That is the document compiled for its own target (every
// architecture and the latest kernel unless it sets them), with its layers,
// written as one line per rule and architecture, sorted, after the default
// and bad-architecture actions. It changes when a rule, a layer or a group
// the document uses changes what the document does; it does not change with
// comments or the order of rules. The expansions of the shipped baselines
// are computed once.
func layerDigest(d *Document, name, alg string) (string, error) {
	hash, ok := digestAlgorithms[alg]
	if !ok {
		return "", fmt.Errorf("policy: unknown digest algorithm %q", alg)
	}

	builtin := strings.HasPrefix(name, BuiltinPrefix)

	var text string

	if v, ok := builtinCanonical.Load(name); builtin && ok {
		text = v.(string)
	} else {
		c, err := d.Compile(Target{})
		if err != nil {
			return "", fmt.Errorf("policy: digest of %s: %w", name, err)
		}

		text = canonical(c.Policy)

		if builtin {
			builtinCanonical.Store(name, text)
		}
	}

	return alg + ":" + hex.EncodeToString(hash([]byte(text))), nil
}

// documentDigest is the content hash of a document with digestAlgorithm.
func documentDigest(d *Document, name string) (string, error) {
	return layerDigest(d, name, digestAlgorithm)
}

// canonical writes a policy as sorted text, one line per rule and
// architecture.
func canonical(p *seccomp.Policy) string {
	var lines []string

	for _, a := range p.Arches {
		for _, r := range p.Rules {
			if len(r.Arches) > 0 && !slices.Contains(r.Arches, a) {
				continue
			}

			if _, ok := a.Syscall(r.Syscall); !ok {
				continue
			}

			var conds []string
			for _, cd := range r.Conds {
				conds = append(conds, fmt.Sprintf("arg%d %d %#x %#x w%d", cd.Arg, cd.Op, cd.Value, cd.ValueTwo, cd.Width))
			}

			lines = append(lines, fmt.Sprintf("%v %s %v %s", a, r.Syscall, r.Action, strings.Join(conds, ", ")))
		}
	}

	lines = append(lines, excludedFromMux(p)...)

	sort.Strings(lines)

	arches := make([]string, len(p.Arches))
	for i, a := range p.Arches {
		arches[i] = a.String()
	}

	sort.Strings(arches)

	head := fmt.Sprintf("arches %s\ndefault %v\nbadarch %v\n", strings.Join(arches, " "), p.DefaultAction, p.BadArchAction)

	return head + strings.Join(lines, "\n") + "\n"
}

// excludedFromMux lists, for canonical, the calls without an i386 number
// that rules of p name and none of them applies to i386. The lines of
// canonical cover numbered calls only, so these lines are all that tells
// such a rule from one that reaches i386 through a multiplexer.
func excludedFromMux(p *seccomp.Policy) []string {
	i386 := seccomp.ArchI386
	if !slices.Contains(p.Arches, i386) {
		return nil
	}

	reaches := map[string]bool{}

	for _, r := range p.Rules {
		if _, numbered := i386.Syscall(r.Syscall); numbered || !muxed(i386, r.Syscall) {
			continue
		}

		reaches[r.Syscall] = reaches[r.Syscall] || len(r.Arches) == 0 || slices.Contains(r.Arches, i386)
	}

	var out []string

	for name, ok := range reaches {
		if !ok {
			out = append(out, fmt.Sprintf("%v %s excluded", i386, name))
		}
	}

	return out
}

// lintLayers reports the content hash of each built-in layer, every drop of
// the document, and the rules of the document that lose to a layer.
func (c *checker) lintLayers() {
	if len(c.layers) == 0 {
		return
	}

	for _, r := range c.layers {
		if !strings.HasPrefix(r.name, BuiltinPrefix) {
			continue
		}

		if c.pinned(r) {
			continue
		}

		digest, err := documentDigest(r.chk.doc, r.name)
		if err != nil {
			continue // Compile reports it
		}

		c.diag(SeverityInfo, CodeLayerDigest, fmt.Sprintf("spec.extends[%d]", r.entry), "",
			"layer %s has the content hash %s; pin it with digest: to make a change to it fail the build", r.name, digest)
	}

	for i, e := range c.doc.Spec.Extends {
		ex := &expander{user: c.user, systemd: c.sdRelease}

		for j, s := range e.Drop {
			sel, ok := parseSelector(s)
			if !ok || sel.neg {
				continue
			}

			names := sortedKeys(ex.eval([]string{s}, true))

			c.diag(SeverityWarning, CodeDrop, fmt.Sprintf("spec.extends[%d].drop[%d]", i, j), "",
				"layer %s abstains on %s: the other layers decide %s", c.layerName(i), listCalls(names), map[bool]string{true: "them", false: "it"}[len(names) > 1])
		}
	}

	c.lintConflicts()
}

// pinned reports whether the entry of spec.extends that names the layer has a
// digest pin. A document that passed validation matches every pin it has.
func (c *checker) pinned(r *layerRef) bool {
	if r.entry >= len(c.doc.Spec.Extends) {
		return false
	}

	e := c.doc.Spec.Extends[r.entry]

	return len(e.Digest) > 0 && e.Builtin != "" && BuiltinPrefix+e.Builtin == r.name
}

// layerName is the name of the layer of entry i of spec.extends.
func (c *checker) layerName(i int) string {
	name := ""

	for _, r := range c.layers {
		if r.entry == i {
			name = r.name // the entry itself comes after its own layers
		}
	}

	if name != "" {
		return name
	}

	e := c.doc.Spec.Extends[i]
	if e.Builtin != "" {
		return BuiltinPrefix + e.Builtin
	}

	return e.Path
}

// conflict is a rule of the document that loses to a layer on some calls.
type conflict struct {
	rule  int
	layer string
	what  string // the winning rule or default of the layer, with its place
	act   seccomp.Action
	calls map[string]bool
}

// lintConflicts reports each rule of the document whose verdict a layer
// overrides with a more restrictive one on some calls, with the rule or
// default of the layer that wins.
func (c *checker) lintConflicts() {
	conflicts, order := c.layerConflicts()

	for _, k := range order {
		cf := conflicts[k]
		rule := &c.doc.Spec.Rules[cf.rule]
		act, _ := buildAction(rule.Action, rule.ArgError, rule.AllowZero, rule.ArgMessage, false)

		c.diag(SeverityWarning, CodeLayerConflict, rule.at, rule.Name,
			"layer %s gives %s %v (%s), which wins over %v of this rule",
			cf.layer, listCalls(sortedKeys(cf.calls)), cf.act, cf.what, act)
	}
}

// overridesLayer reports whether rule i of the document loses to a layer on
// some call, for a rule that no verdict of the document comes from.
func (c *checker) overridesLayer(i int) bool {
	conflicts, _ := c.layerConflicts()

	for _, cf := range conflicts {
		if cf.rule == i {
			return true
		}
	}

	return false
}

// layerConflicts finds the conflicts of the rules of the document with the
// layers, keyed, and the keys in the order found. It considers the rules
// that decide a verdict and the rules whose action is the default of the
// document on calls no other rule changes: those never decide a verdict
// alone, but a layer that denies the call still wins over them.
func (c *checker) layerConflicts() (map[string]*conflict, []string) {
	if c.conflicts != nil {
		return c.conflicts, c.conflictOrder
	}

	own := c.tabulate()

	tabs := make([]*table, len(c.layers))
	for i, r := range c.layers {
		tabs[i] = r.table()
	}

	byKey := map[string]*conflict{}

	var order []string

	add := func(rule int, layer, what string, act seccomp.Action, call string) {
		k := fmt.Sprintf("%d\x00%s\x00%s\x00%v", rule, layer, what, act)

		cf := byKey[k]
		if cf == nil {
			cf = &conflict{rule: rule, layer: layer, what: what, act: act, calls: map[string]bool{}}
			byKey[k] = cf
			order = append(order, k)
		}

		cf.calls[call] = true
	}

	// check finds the layers that win over a contribution of rule with the
	// action act to a call.
	check := func(a seccomp.Arch, name string, rule int, act seccomp.Action) {
		for li, r := range c.layers {
			ltab := tabs[li]
			list := ltab.final[a][name]

			// Only what the layer decides for every argument value: a
			// condition of a layer that narrows the rule is what a layer
			// is for.
			for _, y := range list {
				if y.alts == nil && beats(y.action, act) {
					add(rule, r.name, c.layerSource(r, y), y.action, name)
				}
			}

			if len(list) == 0 && beats(ltab.def, act) && c.t.presentOn(a, name, true) {
				add(rule, r.name, "its default action at "+r.chk.doc.lookup("spec.defaultAction").String(), ltab.def, name)
			}
		}
	}

	for _, a := range c.t.arches {
		for _, name := range sortedKeys(own.final[a]) {
			for _, x := range own.final[a][name] {
				if x.rule >= 0 {
					check(a, name, x.rule, x.action)
				}
			}
		}
	}

	// A rule with the default action that the table dropped: the document
	// decides nothing on its calls, the default applies, and a layer can
	// still deny them.
	ex := &expander{user: c.user, systemd: c.sdRelease}

	for i := range c.doc.Spec.Rules {
		r := &c.doc.Spec.Rules[i]

		if own.wins[i] || own.empty[i] {
			continue
		}

		act, _ := buildAction(r.Action, r.ArgError, r.AllowZero, r.ArgMessage, false)
		if act, _ = c.fall(act); act != own.def {
			continue
		}

		names := ex.eval(r.Syscalls, true)

		for _, a := range c.ruleArches(r) {
			for _, name := range sortedKeys(names) {
				if c.t.presentOn(a, name, names[name]) && len(own.final[a][name]) == 0 {
					check(a, name, i, act)
				}
			}
		}
	}

	c.conflicts, c.conflictOrder = byKey, order

	return byKey, order
}

// layerSource describes the rule of a layer behind a contribution.
func (c *checker) layerSource(r *layerRef, y contrib) string {
	if y.src != nil {
		return "a drop at " + y.src.Pos.String()
	}

	lr := &r.chk.doc.Spec.Rules[y.rule]
	if lr.Name != "" {
		return fmt.Sprintf("rule %s at %s", lr.Name, lr.pos)
	}

	return "the rule at " + lr.pos.String()
}

// beats reports whether a layer's verdict a overrides the verdict b of a
// newer layer: the kernel keeps the most restrictive class, and between
// equal classes the newer filter.
func beats(a, b seccomp.Action) bool {
	return seccomp.CombineVerdicts(a, b) != b
}

// CompileLayers compiles the layers and the document to separate programs,
// in the order to install them (see Compiled.Layers): the kernel then gives
// each call the verdict of the one program of BPF. A document without
// layers is one program.
func (c *Compiled) CompileLayers() ([][]cbpf.RawInstruction, error) {
	parts := c.parts
	if len(parts) == 0 {
		parts = []*seccomp.Policy{c.Policy}
	}

	return seccomp.CompileLayers(c.Options, parts...)
}

// Manifest is what `bpf-seccomp compile --manifest` writes next to the
// outputs, for a CI job to notice a change: the compiler, the layers with
// their content hashes, and the system calls of the compiled policy by
// verdict, per architecture.
type Manifest struct {
	// Compiler is the module path and version of the library.
	Compiler string `json:"compiler"`

	// Policy is metadata.name, Source the file it was read from.
	Policy string `json:"policy"`
	Source string `json:"source,omitempty"`

	// Layers are the layers in the order they are installed.
	Layers []ManifestLayer `json:"layers,omitempty"`

	// DefaultAction is the verdict of every call Syscalls does not list.
	DefaultAction string `json:"defaultAction"`

	// Syscalls maps an architecture to the calls of each verdict. A call
	// whose verdict depends on its arguments is listed under "conditional".
	Syscalls map[string]map[string][]string `json:"syscalls"`
}

// ManifestLayer is a layer in a Manifest.
type ManifestLayer struct {
	Name    string   `json:"name"`
	Policy  string   `json:"policy"`
	Digest  string   `json:"digest"`
	Dropped []string `json:"dropped,omitempty"`
}

// Manifest returns the manifest of the compiled policy.
func (c *Compiled) Manifest() *Manifest {
	m := &Manifest{
		Compiler:      libraryVersion(),
		Policy:        c.Name,
		DefaultAction: c.Policy.DefaultAction.String(),
		Syscalls:      map[string]map[string][]string{},
	}

	if c.doc != nil {
		m.Source = c.doc.file
	}

	for _, l := range c.Layers {
		m.Layers = append(m.Layers, ManifestLayer{Name: l.Name, Policy: l.Policy, Digest: l.Digest, Dropped: l.Dropped})
	}

	for _, a := range c.Policy.Arches {
		verdicts := map[string]map[string]bool{}
		cond := map[string]bool{}

		for _, r := range c.Policy.Rules {
			if len(r.Arches) > 0 && !slices.Contains(r.Arches, a) {
				continue
			}

			if !onArch(a, r.Syscall) {
				continue
			}

			if len(r.Conds) > 0 {
				cond[r.Syscall] = true

				continue
			}

			k := r.Action.String()
			if verdicts[k] == nil {
				verdicts[k] = map[string]bool{}
			}

			verdicts[k][r.Syscall] = true
		}

		out := map[string][]string{}

		for k, set := range verdicts {
			var names []string

			for n := range set {
				if !cond[n] {
					names = append(names, n)
				}
			}

			if len(names) > 0 {
				sort.Strings(names)
				out[k] = names
			}
		}

		if len(cond) > 0 {
			out["conditional"] = sortedKeys(cond)
		}

		m.Syscalls[a.String()] = out
	}

	return m
}

// releaseRE is a release tag: vX.Y.Z, with no pre-release or build suffix.
var releaseRE = regexp.MustCompile(`^v\d+\.\d+\.\d+$`)

// libraryVersion is the module path and version of this library in the
// running program when that is a release tag, and "bpf-seccomp (devel)"
// otherwise: a pseudo-version, a build from a checkout or a modified tree
// would change the manifest with every commit.
func libraryVersion() string {
	const (
		path  = "github.com/tehmaze/bpf"
		devel = "bpf-seccomp (devel)"
	)

	info, ok := debug.ReadBuildInfo()
	if !ok {
		return devel
	}

	version := ""

	if info.Main.Path == path {
		version = info.Main.Version
	}

	for _, d := range info.Deps {
		if d.Path == path {
			version = d.Version
		}
	}

	if !releaseRE.MatchString(version) {
		return devel
	}

	return path + " " + version
}
