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
	"github.com/tehmaze/bpf/seccomp"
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

	// Kernel is the target kernel, the zero value for the latest.
	Kernel bpf.KernelVersion

	// Runtime is the pass-through of the document.
	Runtime Runtime

	// Sources says, for each rule of Policy, the rule of the document that
	// decides its action.
	Sources []Source

	// SystemdRelease is the release of the systemd dialect (target.systemd), 0 when
	// the target has none.
	SystemdRelease int

	// Diags are the warnings and infos of Lint for the target.
	Diags Diagnostics

	doc *Document
}

// Source is the rule of a document that a compiled rule comes from.
type Source struct {
	// Rule is the name of the rule, "" if it has none.
	Rule string

	// Index is the position of the rule in spec.rules, -1 for the default
	// action.
	Index int

	// Pos is where the rule is in the file.
	Pos Pos
}

// table is the verdict of the document for every system call that a rule
// names, per architecture.
type table struct {
	def seccomp.Action

	// verdict[arch][name] is the winning rule of that call.
	verdict map[seccomp.Arch]map[string]winner

	// wins[i] is set when rule i decides at least one call to a verdict
	// that is not the default.
	wins []bool

	// empty[i] is set when rule i names no call that exists on a target
	// architecture at the target kernel.
	empty []bool

	// gated[arch][name] is set for a call the architecture has but that a
	// group named for kernels newer than the target: it is left out there.
	gated map[seccomp.Arch]map[string]bool

	// downgraded lists the actions replaced for the target kernel.
	downgraded []downgrade
}

type winner struct {
	action seccomp.Action
	rule   int
}

type downgrade struct {
	path     string
	rule     string
	from, to seccomp.Action
}

// Compile validates the document against the target t and compiles it.
func (d *Document) Compile(t Target) (*Compiled, error) {
	c := d.check(t)
	if err := c.diags.Err(); err != nil {
		return nil, err
	}

	tab := c.tabulate()

	p := &seccomp.Policy{
		DefaultAction: tab.def,
		Arches:        slices.Clone(c.t.arches),
	}

	if s := d.Spec.BadArchAction; s != "" {
		act, _ := buildAction(s, "", false, "", false)
		p.BadArchAction, _ = c.fall(act)
	}

	out := &Compiled{
		Name:           d.Metadata.Name,
		Policy:         p,
		Arches:         p.Arches,
		Kernel:         c.t.kernel,
		Runtime:        d.Spec.Runtime,
		SystemdRelease: c.t.systemd,
		doc:            d,
	}

	out.Options = seccomp.CompileOptions{
		ByteOrder:      binary.LittleEndian,
		Kernel:         c.t.kernel,
		ActionFallback: c.t.fallback,
	}

	if s := d.Spec.UnknownSyscallsArgError; s != "" {
		n, _ := ParseErrno(s, false)
		out.Options.UnknownSyscalls = seccomp.UnknownSyscallsErrno
		out.Options.UnknownSyscallErrno = n
	}

	c.emit(tab, out)

	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("policy: %s: %w", d.Metadata.Name, err)
	}

	out.Diags = d.Lint(t)

	return out, nil
}

// fall applies the action fallback of the target to act. changed reports
// whether it was replaced.
func (c *checker) fall(act seccomp.Action) (res seccomp.Action, changed bool) {
	if c.t.kernel.IsZero() || c.t.fallback != seccomp.FallbackDowngrade {
		return act, false
	}

	if c.t.kernel.AtLeast(seccomp.ActionSince(act)) {
		return act, false
	}

	return seccomp.ActKillThread, true
}

// tabulate evaluates the rules for every call of every target architecture.
// The document must have passed validation.
func (c *checker) tabulate() *table {
	d := c.doc
	s := &d.Spec

	tab := &table{
		verdict: map[seccomp.Arch]map[string]winner{},
		wins:    make([]bool, len(s.Rules)),
		empty:   make([]bool, len(s.Rules)),
	}

	def, _ := buildAction(s.DefaultAction, s.DefaultArgError, false, s.DefaultArgMessage, true)

	var changed bool

	if tab.def, changed = c.fall(def); changed {
		tab.downgraded = append(tab.downgraded, downgrade{"spec.defaultAction", "", def, tab.def})
	}

	ex := &expander{user: c.user, systemd: c.sdRelease}

	tab.gated = map[seccomp.Arch]map[string]bool{}

	for _, a := range c.t.arches {
		tab.verdict[a] = map[string]winner{}
		tab.gated[a] = map[string]bool{}
	}

	acts := make([]seccomp.Action, len(s.Rules))

	type call struct {
		arch seccomp.Arch
		name string
	}

	covered := make([][]call, len(s.Rules))

	for i := range s.Rules {
		r := &s.Rules[i]

		act, _ := buildAction(r.Action, r.ArgError, r.AllowZero, r.ArgMessage, false)

		var ch bool
		if acts[i], ch = c.fall(act); ch {
			tab.downgraded = append(tab.downgraded, downgrade{r.at + ".action", r.Name, act, acts[i]})
		}

		arches := c.t.arches

		if len(r.Architectures) > 0 {
			arches = nil

			for _, n := range r.Architectures {
				a, _ := seccomp.ParseArch(n)
				if slices.Contains(c.t.arches, a) {
					arches = append(arches, a)
				}
			}
		}

		names := ex.eval(r.Syscalls, true)
		tab.empty[i] = true

		for _, a := range arches {
			for name, explicit := range names {
				if !presentOn(a, name, explicit, c.t.kernel) {
					if _, ok := a.Syscall(name); ok {
						tab.gated[a][name] = true
					}

					continue
				}

				tab.empty[i] = false
				covered[i] = append(covered[i], call{a, name})

				cur, has := tab.verdict[a][name]
				if !has || seccomp.MoreRestrictive(acts[i], cur.action) < 0 {
					tab.verdict[a][name] = winner{acts[i], i}
				}
			}
		}
	}

	// A rule decides a verdict where its action is the outcome and not the
	// default; rules with the same action share a verdict.
	for i, calls := range covered {
		for _, cl := range calls {
			if w := tab.verdict[cl.arch][cl.name]; w.action == acts[i] && w.action != tab.def {
				tab.wins[i] = true

				break
			}
		}
	}

	return tab
}

// emit writes the rules of tab into out.Policy.
func (c *checker) emit(tab *table, out *Compiled) {
	names := map[string]bool{}

	for _, m := range tab.verdict {
		for n := range m {
			names[n] = true
		}
	}

	for _, name := range sortedKeys(names) {
		// The architectures that have the call at the target kernel.
		var present []seccomp.Arch

		for _, a := range c.t.arches {
			if _, ok := a.Syscall(name); ok && !tab.gated[a][name] {
				present = append(present, a)
			}
		}

		byAction := map[seccomp.Action][]seccomp.Arch{}

		var actions []seccomp.Action

		for _, a := range present {
			w, ok := tab.verdict[a][name]
			if !ok || w.action == tab.def {
				continue
			}

			if _, seen := byAction[w.action]; !seen {
				actions = append(actions, w.action)
			}

			byAction[w.action] = append(byAction[w.action], a)
		}

		sort.Slice(actions, func(i, j int) bool { return seccomp.MoreRestrictive(actions[i], actions[j]) < 0 })

		for _, act := range actions {
			arches := byAction[act]

			rule := seccomp.Rule{Syscall: name, Action: act}
			if len(arches) < len(present) {
				rule.Arches = arches
			}

			w := tab.verdict[arches[0]][name]
			sr := &c.doc.Spec.Rules[w.rule]

			out.Policy.Rules = append(out.Policy.Rules, rule)
			out.Sources = append(out.Sources, Source{Rule: sr.Name, Index: w.rule, Pos: sr.pos})
		}
	}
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

	js, err := c.Policy.MarshalOCI()
	if err != nil {
		return nil, err
	}

	return addRuntime(js, c.Runtime)
}

// Docker renders the compiled policy as a Docker (moby) seccomp profile, with
// the per-architecture rules of the policy as "includes.arches".
func (c *Compiled) Docker() ([]byte, error) {
	js, err := c.Policy.MarshalDocker()
	if err != nil {
		return nil, err
	}

	return addRuntime(js, c.Runtime)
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
