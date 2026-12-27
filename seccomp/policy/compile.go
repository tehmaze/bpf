package policy

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/cbpf"
	"github.com/tehmaze/bpf/kernel"
	"github.com/tehmaze/bpf/seccomp"
	"github.com/tehmaze/bpf/seccomp/yamlprofile"
)

// Compiled is a policy compiled for a target. The encoders write it as OCI
// or Docker JSON or as BPF.
type Compiled struct {
	// Name is metadata.name.
	Name string

	// Policy is the compiled policy: one rule per system call and action,
	// none that overlap, none that equal the default action.
	Policy *seccomp.Policy

	// Options are the options to compile Policy to BPF with: the target
	// kernel, the action fallback and the handling of unknown system calls.
	Options seccomp.CompileOptions

	// Arches are the architectures of the target.
	Arches []seccomp.Arch

	// Kernel is the target kernel, the zero value for the latest and for a
	// profile target.
	Kernel bpf.KernelVersion

	// Profile is the set of the distribution kernel the target names with
	// target.profile, nil when it has none. Options.Features answers from
	// it.
	Profile *kernel.Set

	// Runtime is the pass-through of the document.
	Runtime Runtime

	// Sources says, for each rule of Policy, the rule of the document that
	// decides its action.
	Sources []Source

	// SystemdRelease is the release of the systemd dialect: target.systemd,
	// or else the release of the profile of the target. 0 when there is
	// neither, or no table for the release of the profile.
	SystemdRelease int

	// SystemdBuild is the distribution build of SystemdRelease that the
	// profile of the target runs, such as "el9" (see seccomp.SystemdBuilds).
	// "" for the upstream release.
	SystemdBuild string

	// systemdFromProfile is set when SystemdRelease is the release of the
	// profile, which a SystemdOptions.Build of another release overrides.
	systemdFromProfile bool

	// Diags are the warnings and infos of Lint for the target.
	Diags Diagnostics

	// Layers are the policies of spec.extends, and those they extend in
	// turn, in the order they are installed as separate filters: the
	// layers of an entry before the entry, and every layer before the
	// document. Policy stacks them with the rules of the document.
	Layers []Layer

	doc *Document

	// own is the policy of the document without its layers.
	own *seccomp.Policy

	// tables are what the document and its layers decide per architecture.
	tables []*table

	// parts are the layers and own, in the order they are installed, with
	// the sources of their rules, their names and documents.
	parts     []*seccomp.Policy
	partSrc   [][]Source
	partNames []string
	partDocs  []*Document
}

// Layer is a policy a document extends, compiled for the target of the
// document.
type Layer struct {
	// Name is BuiltinPrefix and the name of a shipped baseline, or the path
	// of a policy file.
	Name string

	// Policy is metadata.name of the layer.
	Policy string

	// Digest is "sha256:" and the hex SHA-256 of the canonical expansion of
	// the layer as written, before drops. A digest: pin may use another
	// algorithm of the same expansion (sha384, sha512).
	Digest string

	// Dropped are the system calls the layer abstains on, sorted.
	Dropped []string

	// Compiled is the layer compiled for the target, with an Allow rule
	// for each dropped call.
	Compiled *seccomp.Policy
}

// Source is the rule of a document that a compiled rule comes from.
type Source struct {
	// Rule is the name of the rule, "" if it has none.
	Rule string

	// Index is the position of the rule in spec.rules, -1 for the default
	// action and for a drop.
	Index int

	// Pos is where the rule is in the file: for a drop, the entry of
	// spec.extends that drops the call.
	Pos Pos

	// Layer is the Name of the layer the rule belongs to, "" for the
	// document itself.
	Layer string

	// Drop is set for the Allow rule that stands for a dropped call.
	Drop bool
}

// table is what the rules of the document decide for every system call that
// a rule names, per architecture.
type table struct {
	def seccomp.Action

	// final[arch][name] are the contributions of the rules to that call
	// that change its verdict: see prune.
	final map[seccomp.Arch]map[string][]contrib

	// wins[i] is set when rule i decides at least one call to a verdict
	// that is not the default.
	wins []bool

	// empty[i] is set when rule i names no call that exists on a target
	// architecture at the target kernel.
	empty []bool

	// gated[arch][name] is set for a call the architecture has but that a
	// group named for kernels newer than the target: it is left out there.
	gated map[seccomp.Arch]map[string]bool

	// named[arch][name] is set for a call that a rule names and the target
	// has on arch.
	named map[seccomp.Arch]map[string]bool

	// downgraded lists the actions replaced for the target kernel.
	downgraded []downgrade
}

// contrib is what one rule says about one call on one architecture: its
// action, when the conditions hold. alts are the conditions, as lowered by
// lowerMatchArgs; nil means the rule always applies.
type contrib struct {
	action seccomp.Action
	rule   int
	alts   [][]seccomp.Cond

	// src, when set, is the source of a contribution that no rule of the
	// document makes: the Allow of a drop.
	src *Source
}

type downgrade struct {
	path     string
	rule     string
	from, to seccomp.Action
}

// Compile validates the document against the target t and compiles it. A
// document with spec.extends is compiled with its layers: each layer, with
// its drops, is a policy of its own, and seccomp.Stack merges them with the
// rules of the document into one policy that gives every call the verdict
// the kernel gives it with the layers installed as separate filters (see
// Compiled.CompileLayers).
func (d *Document) Compile(t Target) (*Compiled, error) {
	c := d.check(t)
	if err := c.diags.Err(); err != nil {
		return nil, err
	}

	tab := c.tabulate()
	p, src := c.build(tab)

	out := &Compiled{
		Name:           d.Metadata.Name,
		Policy:         p,
		Sources:        src,
		Arches:         p.Arches,
		Kernel:         c.t.kernel,
		Profile:        c.t.profile,
		Runtime:        d.Spec.Runtime,
		SystemdRelease: c.t.systemd,
		SystemdBuild:   profileBuild(c.t.profile, c.t.systemd),
		doc:            d,
		own:            p,
		tables:         []*table{tab},

		systemdFromProfile: c.t.systemdFromProfile,
	}

	out.Options = seccomp.CompileOptions{
		ByteOrder:      binary.LittleEndian,
		Kernel:         c.t.kernel,
		Features:       c.t.features,
		ActionFallback: c.t.fallback,
	}

	if s := d.Spec.UnknownSyscallsArgError; s != "" {
		n, _ := ParseErrno(s, false)
		out.Options.UnknownSyscalls = seccomp.UnknownSyscallsErrno
		out.Options.UnknownSyscallErrno = n
	}

	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("policy: %s: %w", d.Metadata.Name, err)
	}

	if len(c.layers) > 0 {
		if err := c.stack(out); err != nil {
			return nil, err
		}
	}

	out.Diags = d.Lint(t)

	return out, nil
}

// build makes the policy of the document alone from its table, with the
// rule of the document behind each of its rules.
func (c *checker) build(tab *table) (*seccomp.Policy, []Source) {
	p := &seccomp.Policy{
		DefaultAction: tab.def,
		Arches:        slices.Clone(c.t.arches),
	}

	if s := c.doc.Spec.BadArchAction; s != "" {
		act, _ := buildAction(s, "", false, "", false)
		p.BadArchAction, _ = c.fall(act)
	}

	return p, c.emit(tab, p)
}

// fall applies the action fallback of the target to act. changed reports
// whether it was replaced.
func (c *checker) fall(act seccomp.Action) (res seccomp.Action, changed bool) {
	if c.t.fallback != seccomp.FallbackDowngrade || c.t.hasAction(act) {
		return act, false
	}

	return replacement(act), true
}

// tabulate evaluates the rules for every call of every target architecture.
// The document must have passed validation.
func (c *checker) tabulate() *table {
	d := c.doc
	s := &d.Spec

	tab := &table{
		final: map[seccomp.Arch]map[string][]contrib{},
		wins:  make([]bool, len(s.Rules)),
		empty: make([]bool, len(s.Rules)),
	}

	def, _ := buildAction(s.DefaultAction, s.DefaultArgError, false, s.DefaultArgMessage, true)

	var changed bool

	if tab.def, changed = c.fall(def); changed {
		tab.downgraded = append(tab.downgraded, downgrade{"spec.defaultAction", "", def, tab.def})
	}

	ex := &expander{user: c.user, systemd: c.sdRelease}

	tab.gated = map[seccomp.Arch]map[string]bool{}
	tab.named = map[seccomp.Arch]map[string]bool{}
	all := map[seccomp.Arch]map[string][]contrib{}

	for _, a := range c.t.arches {
		all[a] = map[string][]contrib{}
		tab.gated[a] = map[string]bool{}
		tab.named[a] = map[string]bool{}
	}

	for i := range s.Rules {
		r := &s.Rules[i]

		act, _ := buildAction(r.Action, r.ArgError, r.AllowZero, r.ArgMessage, false)

		var ch bool

		act, ch = c.fall(act)
		if ch {
			orig, _ := buildAction(r.Action, r.ArgError, r.AllowZero, r.ArgMessage, false)
			tab.downgraded = append(tab.downgraded, downgrade{r.at + ".action", r.Name, orig, act})
		}

		names := ex.eval(r.Syscalls, true)
		tab.empty[i] = true

		for _, a := range c.ruleArches(r) {
			for name, explicit := range names {
				if !c.t.presentOn(a, name, explicit) {
					if _, ok := a.Syscall(name); ok {
						tab.gated[a][name] = true
					}

					continue
				}

				tab.empty[i] = false
				tab.named[a][name] = true

				ct := contrib{action: act, rule: i}

				if len(r.MatchArgs) > 0 {
					alts, probs := lowerMatchArgs(r.MatchArgs, a, name)
					if len(probs) > 0 {
						continue
					}

					if !slices.ContainsFunc(alts, func(alt []seccomp.Cond) bool { return len(alt) == 0 }) {
						ct.alts = alts
						if len(alts) == 0 {
							continue // the conditions can never hold
						}
					}
				}

				all[a][name] = append(all[a][name], ct)
			}
		}
	}

	for a, byName := range all {
		tab.final[a] = map[string][]contrib{}

		for name, list := range byName {
			kept := prune(list, tab.def)
			if len(kept) == 0 {
				continue
			}

			tab.final[a][name] = kept

			for _, k := range kept {
				tab.wins[k.rule] = true
			}
		}
	}

	return tab
}

// prune removes from the contributions to one call what cannot change the
// verdict, which is the most restrictive action of the rules that hold, or
// def when none does:
//
//   - a rule is dominated by an unconditional rule whose action is at least
//     as restrictive, because that one holds whenever it does;
//   - the strongest unconditional rule is redundant when its action is the
//     default and nothing less restrictive is left to override;
//   - a conditional rule with the default action is redundant unless a rule
//     with a less restrictive action is left for it to override.
func prune(list []contrib, def seccomp.Action) []contrib {
	var top *contrib // the most restrictive unconditional contribution

	for i := range list {
		if list[i].alts == nil && (top == nil || seccomp.MoreRestrictive(list[i].action, top.action) < 0) {
			top = &list[i]
		}
	}

	var kept []contrib

	for _, x := range list {
		switch {
		case x.alts == nil:
			if x.action == top.action && x.action != def {
				kept = append(kept, x)
			}
		case top != nil && seccomp.MoreRestrictive(top.action, x.action) <= 0:
			// dominated
		default:
			kept = append(kept, x)
		}
	}

	// A conditional rule that only repeats the default is of use when
	// something less restrictive could otherwise win.
	loosest := false

	for _, x := range kept {
		if seccomp.MoreRestrictive(x.action, def) > 0 {
			loosest = true
		}
	}

	out := kept[:0:0]

	for _, x := range kept {
		if x.alts != nil && x.action == def && !loosest {
			continue
		}

		out = append(out, x)
	}

	return out
}

// emit writes the rules of tab into p: for each call, the contributions of
// the architectures that agree become one rule with an Arches filter where
// they do not cover every architecture that has the call. It returns the
// source of each rule.
func (c *checker) emit(tab *table, p *seccomp.Policy) []Source {
	var sources []Source

	names := map[string]bool{}

	for _, m := range tab.final {
		for n := range m {
			names[n] = true
		}
	}

	type group struct {
		action seccomp.Action
		alts   [][]seccomp.Cond
		rule   int
		src    *Source
		arches []seccomp.Arch
	}

	for _, name := range sortedKeys(names) {
		// The architectures that a rule for the call applies to at the
		// target kernel. One without a scope applies to all of them.
		var present []seccomp.Arch

		for _, a := range c.t.arches {
			if onArch(a, name) && !tab.gated[a][name] {
				present = append(present, a)
			}
		}

		var groups []*group

		for _, a := range present {
			for _, k := range tab.final[a][name] {
				var g *group

				for _, x := range groups {
					if x.action == k.action && fmt.Sprint(x.alts) == fmt.Sprint(k.alts) {
						g = x

						break
					}
				}

				if g == nil {
					g = &group{action: k.action, alts: k.alts, rule: k.rule, src: k.src}
					groups = append(groups, g)
				}

				if !slices.Contains(g.arches, a) {
					g.arches = append(g.arches, a)
				}
			}
		}

		sort.SliceStable(groups, func(i, j int) bool {
			if cmp := seccomp.MoreRestrictive(groups[i].action, groups[j].action); cmp != 0 {
				return cmp < 0
			}

			return fmt.Sprint(groups[i].alts) < fmt.Sprint(groups[j].alts)
		})

		for _, g := range groups {
			var src Source

			if g.src != nil {
				src = *g.src
			} else {
				sr := &c.doc.Spec.Rules[g.rule]
				src = Source{Rule: sr.Name, Index: g.rule, Pos: sr.pos}
			}

			alts := g.alts
			if alts == nil {
				alts = [][]seccomp.Cond{nil}
			}

			for _, alt := range alts {
				rule := seccomp.Rule{Syscall: name, Action: g.action, Conds: slices.Clone(alt)}
				if len(g.arches) < len(present) {
					rule.Arches = slices.Clone(g.arches)
				}

				p.Rules = append(p.Rules, rule)
				sources = append(sources, src)
			}
		}
	}

	return sources
}

// ErrPerArch is wrapped by the error OCI returns for a policy whose rules
// differ between architectures.
var ErrPerArch = errors.New("policy: rules differ between architectures")

// OCI renders the compiled policy as the JSON of an OCI LinuxSeccomp object.
// Runtime fields of the document are added. OCI has no per-architecture
// rules: a policy that has them must be compiled for one architecture, or
// written as Docker output.
func (c *Compiled) OCI() ([]byte, error) {
	if c.perArch() {
		return nil, fmt.Errorf("%w: OCI JSON cannot express that; compile for one architecture (target.architectures) or write Docker JSON", ErrPerArch)
	}

	p, err := c.libseccompPolicy()
	if err != nil {
		return nil, err
	}

	js, err := p.MarshalOCI()
	if err != nil {
		return nil, err
	}

	return addRuntime(js, c.Runtime)
}

// SPO renders the compiled policy as the YAML of a SeccompProfile resource of
// the Kubernetes Security Profiles Operator named name. The resource is
// cluster scoped (security-profiles-operator v1.1.3), so it has no namespace.
// The resource is the OCI object with a few limits (see
// yamlprofile.SPOProfile.Marshal), and it has no per-architecture rules: a
// policy that has them must be compiled for one architecture, as for OCI.
// The runtime fields of the document are written as well.
func (c *Compiled) SPO(name string) ([]byte, error) {
	prof, _, err := c.spoProfile(name)
	if err != nil {
		return nil, err
	}

	return prof.Marshal()
}

// SPOOnBase is SPO for a profile that names the base profile baseName
// (spec.baseProfileName) and lists only the rules beyond it. base is the
// compiled policy of the profile baseName, for the same architectures, or
// SPOOnBase fails. The policy
// must be the base with rules added: the operator merges a base by union, so
// a policy that denies what the base allows fails with an error wrapping
// yamlprofile.ErrNotOnBase.
func (c *Compiled) SPOOnBase(name, baseName string, base *Compiled) ([]byte, error) {
	if !slices.Equal(c.Arches, base.Arches) {
		return nil, fmt.Errorf("base %s is compiled for %v, the policy for %v: compile both for the same architectures", baseName, base.Arches, c.Arches)
	}

	prof, _, err := c.spoProfile(name)
	if err != nil {
		return nil, err
	}

	bp, err := base.libseccompPolicy()
	if err != nil {
		return nil, fmt.Errorf("base %s: %w", baseName, err)
	}

	return prof.MarshalOnBase(baseName, bp)
}

func (c *Compiled) spoProfile(name string) (*yamlprofile.SPOProfile, *seccomp.Policy, error) {
	if c.perArch() {
		return nil, nil, fmt.Errorf("%w: SPO YAML cannot express that; compile for one architecture (target.architectures)", ErrPerArch)
	}

	p, err := c.libseccompPolicy()
	if err != nil {
		return nil, nil, err
	}

	return &yamlprofile.SPOProfile{
		Name:             name,
		Policy:           p,
		Flags:            c.Runtime.Flags,
		ListenerPath:     c.Runtime.ListenerPath,
		ListenerMetadata: c.Runtime.ListenerMetadata,
	}, p, nil
}

// libseccompPolicy is the policy as a runtime that hands it to libseccomp
// reads it: with the conditions OCI can express and no overlapping rules.
func (c *Compiled) libseccompPolicy() (*seccomp.Policy, error) {
	if err := c.checkOCIConds(); err != nil {
		return nil, err
	}

	return libseccompSafe(c.Policy)
}

// Docker renders the compiled policy as a Docker (moby) seccomp profile, with
// the per-architecture rules of the policy as "includes.arches" or
// "excludes.arches", whichever names fewer architectures.
func (c *Compiled) Docker() ([]byte, error) {
	p, err := c.libseccompPolicy()
	if err != nil {
		return nil, err
	}

	js, err := p.MarshalDocker()
	if err != nil {
		return nil, err
	}

	return addRuntime(js, c.Runtime)
}

// checkOCIConds fails for a comparison of 32 bits that OCI and Docker cannot
// express, naming the rule of the document it comes from: only Equal and
// MaskedEqual have a form in a 32-bit width, and the rules of Policy are
// lowered, so the library's own error would number a rule the author never
// wrote.
func (c *Compiled) checkOCIConds() error {
	for i, r := range c.Policy.Rules {
		for _, cd := range r.Conds {
			if cd.Width != 32 || cd.Op == seccomp.OpEqual || cd.Op == seccomp.OpMaskedEqual {
				continue
			}

			return fmt.Errorf("%w: %s: %s", seccomp.ErrNotRepresentable, c.sourceLabel(i, r.Syscall), c.ociCondProblem(i, cd))
		}
	}

	return nil
}

// sourceLabel says which rule of the document the rule i of Policy comes
// from.
func (c *Compiled) sourceLabel(i int, call string) string {
	if i >= len(c.Sources) {
		return fmt.Sprintf("rule %d (%s)", i, call)
	}

	src := c.Sources[i]

	label := "a rule"
	if src.Rule != "" {
		label = "rule " + src.Rule
	}

	switch {
	case src.Layer != "":
		label += " of layer " + src.Layer
	case src.Index >= 0:
		label += fmt.Sprintf(" (spec.rules[%d])", src.Index)
	}

	if pos := src.Pos.String(); pos != "" {
		label += " at " + pos
	}

	return label + " for " + call
}

// ociCondProblem explains a 32-bit condition OCI cannot express in the terms
// of the matchArgs entry it was lowered from.
func (c *Compiled) ociCondProblem(i int, cd seccomp.Cond) string {
	op := opNames[cd.Op]

	var entry string

	if i < len(c.Sources) && c.Sources[i].Layer == "" && c.Sources[i].Index >= 0 {
		for j, m := range c.doc.Spec.Rules[c.Sources[i].Index].MatchArgs {
			if m.Index != int(cd.Arg) || m.Operator == "" {
				continue
			}

			switch m.Operator {
			case opEqual, "Mask", "AllBitsSet", "NoBitsSet", "MaskedEqual":
				continue
			}

			op, entry = m.Operator, fmt.Sprintf("matchArgs[%d]", j)

			break
		}
	}

	if entry != "" {
		return fmt.Sprintf("%s of argument %d is compared as 32 bits and OCI has no such form; width: 64 on %s compares the whole register, which OCI can express",
			op, cd.Arg, entry)
	}

	return fmt.Sprintf("a 32-bit comparison with operator %s of argument %d has no OCI form; width: 64 compares the whole register, which OCI can express", op, cd.Arg)
}

// opNames are the names of the comparison operators of the compiled rules.
var opNames = map[seccomp.Op]string{
	seccomp.OpNotEqual:     "NotEqual",
	seccomp.OpLessThan:     "LessThan",
	seccomp.OpLessEqual:    "LessEqual",
	seccomp.OpEqual:        "Equal",
	seccomp.OpGreaterEqual: "GreaterEqual",
	seccomp.OpGreaterThan:  "GreaterThan",
	seccomp.OpMaskedEqual:  "MaskedEqual",
}

// BPFDiags returns the findings that matter only for raw BPF output. Lint
// does not report them, because OCI and Docker cannot express the better
// choice and systemd refuses it: SP2005 for a badArchAction of KillThread,
// written or by default, where KillProcess also stops the other threads of
// a process that switches ABI.
func (c *Compiled) BPFDiags() Diagnostics {
	if c.doc == nil {
		return nil
	}

	s := &c.doc.Spec

	if s.BadArchAction != "" && s.BadArchAction != "KillThread" {
		return nil
	}

	path := "spec.badArchAction"
	if s.BadArchAction == "" {
		path = "spec"
	}

	return Diagnostics{{
		Pos:      c.doc.lookup(path),
		Severity: SeverityWarning,
		Code:     CodeBadArchKillThread,
		Msg:      "badArchAction is KillThread; KillProcess also stops the other threads of a process that switches ABI",
	}}
}

// BPF compiles the policy to a classic BPF seccomp filter in little endian
// instruction order, for all target architectures.
func (c *Compiled) BPF() ([]cbpf.RawInstruction, error) {
	return c.Policy.CompileWith(c.Options)
}

func (c *Compiled) perArch() bool {
	for _, r := range c.Policy.Rules {
		if len(r.Arches) > 0 && len(c.Policy.Arches) > 1 {
			return true
		}
	}

	return false
}

// addRuntime adds the pass-through fields to the closing of a JSON object.
func addRuntime(js []byte, rt Runtime) ([]byte, error) {
	var extra bytes.Buffer

	add := func(key string, v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}

		fmt.Fprintf(&extra, ",\n  %q: %s", key, b)

		return nil
	}

	if len(rt.Flags) > 0 {
		if err := add("flags", rt.Flags); err != nil {
			return nil, err
		}
	}

	if rt.ListenerPath != "" {
		if err := add("listenerPath", rt.ListenerPath); err != nil {
			return nil, err
		}
	}

	if rt.ListenerMetadata != "" {
		if err := add("listenerMetadata", rt.ListenerMetadata); err != nil {
			return nil, err
		}
	}

	if extra.Len() == 0 {
		return js, nil
	}

	end := bytes.LastIndexByte(js, '}')
	if end < 0 {
		return nil, errors.New("policy: encoder output is not a JSON object")
	}

	body := bytes.TrimRight(js[:end], "\n ")

	out := append(slices.Clone(body), extra.Bytes()...)
	out = append(out, '\n', '}', '\n')

	return out, nil
}
