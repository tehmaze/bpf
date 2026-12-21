package seccomp

import (
	"fmt"
	"slices"
)

// DecisionSource says which part of a [Policy] decided a call.
type DecisionSource uint8

const (
	// DecisionRule means a rule matched; [Decision.Rule] is its index. It is
	// the most restrictive of the matching rules.
	DecisionRule DecisionSource = iota + 1

	// DecisionDefault means no rule matched: the call got
	// [Policy.DefaultAction].
	DecisionDefault

	// DecisionBadArch means the ABI of the call is not in [Policy.Arches]:
	// the call got [Policy.BadArchAction].
	DecisionBadArch

	// DecisionUnknown means the unknown-system-call handling of
	// [CompileOptions.UnknownSyscalls] answered: the call got
	// [CompileOptions.UnknownSyscallErrno] (default ENOSYS).
	DecisionUnknown
)

func (s DecisionSource) String() string {
	switch s {
	case DecisionRule:
		return "rule"
	case DecisionDefault:
		return "default"
	case DecisionBadArch:
		return "bad-arch"
	case DecisionUnknown:
		return "unknown"
	}
	return fmt.Sprintf("DecisionSource(%d)", uint8(s))
}

// Decision is the outcome of [Evaluator.Evaluate] for one call.
type Decision struct {
	// Action is what the compiled filter returns for the call.
	Action Action

	// Source says which part of the policy produced Action.
	Source DecisionSource

	// Rule is the index in [Policy.Rules] of the rule that decided the call
	// when Source is [DecisionRule], and -1 otherwise. When several rules
	// match, it is the one with the most restrictive action; of rules with
	// equal actions, the lowest index.
	Rule int
}

// evalRule is a rule resolved to one system call number of one architecture.
type evalRule struct {
	rule   int
	action Action
	conds  []Cond
}

// evalArch holds the rules of one architecture by system call number.
type evalArch struct {
	narrow bool
	rules  map[uint32][]evalRule
}

// Evaluator is a [Policy] prepared for repeated evaluation with fixed
// options: the rules are resolved to system call numbers once. It is
// immutable, holds no reference to the policy it was made from and is safe
// for concurrent use.
type Evaluator struct {
	arches  map[Arch]*evalArch
	has64   bool // x86_64 is in the policy
	hasX32  bool // x32 is in the policy
	deflt   Action
	badArch Action
	stub    *unknownStub
	env     evalEnv
}

// Evaluator prepares p for [Evaluator.Evaluate] with opts. It checks the
// policy and the options as [Policy.EvaluateWith] does and fails with the
// same errors: from [Policy.Validate], for unknown option values, for a
// conditional rule on an i386 multiplexed call under [MultiplexReject], for
// a name that does not resolve under [UnresolvedError] and for an action the
// target kernel lacks under [FallbackError]. Later changes to p do not
// affect the Evaluator.
func (p *Policy) Evaluator(opts CompileOptions) (*Evaluator, error) {
	if err := opts.validateKernelOptions(); err != nil {
		return nil, err
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	p, err := p.expandGroups(true)
	if err != nil {
		return nil, err
	}
	if err := p.checkMultiplexed(opts); err != nil {
		return nil, err
	}
	if err := p.checkResolved(opts); err != nil {
		return nil, err
	}
	rp, err := p.forTarget(opts)
	if err != nil {
		return nil, err
	}
	e := &Evaluator{
		arches:  make(map[Arch]*evalArch, len(rp.Arches)),
		has64:   slices.Contains(rp.Arches, ArchX86_64),
		hasX32:  slices.Contains(rp.Arches, ArchX32),
		deflt:   rp.DefaultAction,
		badArch: rp.BadArchAction,
		stub:    newUnknownStub(rp, opts),
		env: evalEnv{
			tbl:        opts.Syscalls,
			mux:        opts.Multiplexed,
			notInTable: opts.UnknownSyscalls == UnknownSyscallsNotInTable,
			unknown:    opts.unknownAction(),
		},
	}
	for _, a := range rp.Arches {
		ea := &evalArch{narrow: is32bit(a), rules: map[uint32][]evalRule{}}
		for i, r := range rp.Rules {
			for _, t := range ruleTargetsMux(a, r, opts.Syscalls, opts.Multiplexed) {
				ea.rules[t.nr] = append(ea.rules[t.nr], evalRule{rule: rp.origIndex(i), action: r.Action, conds: t.conds})
			}
		}
		e.arches[a] = ea
	}
	return e, nil
}

// Evaluate returns what the filter compiled from the policy with the
// Evaluator's options does for the call d made under the ABI arch, and what
// decided it. Action equals the result of [Policy.EvaluateWith]; see
// [Policy.Evaluate] for the semantics. d.Arch is ignored. Evaluate does not
// allocate.
func (e *Evaluator) Evaluate(arch Arch, d *Data) Decision {
	nr := uint32(d.NR)
	if e.stub.answers(arch, nr) {
		return Decision{Action: e.stub.action, Source: DecisionUnknown, Rule: -1}
	}
	if arch == ArchX86_64 || arch == ArchX32 {
		arch = resolveX86(d.NR, e.has64, e.hasX32)
	}
	ea := e.arches[arch]
	if ea == nil {
		return Decision{Action: e.badArch, Source: DecisionBadArch, Rule: -1}
	}
	cands := ea.rules[nr]
	best := -1
targets:
	for i := range cands {
		c := &cands[i]
		for _, cd := range c.conds {
			arg := d.Args[cd.Arg%6]
			if ea.narrow || cd.Width == 32 {
				arg = uint64(uint32(arg))
			}
			if cd.Arg > 5 || !condHolds(cd, arg) {
				continue targets
			}
		}
		if best < 0 || moreRestrictive(c.action, cands[best].action) < 0 {
			best = i
		}
	}
	if best >= 0 {
		return Decision{Action: cands[best].action, Source: DecisionRule, Rule: cands[best].rule}
	}
	// With x86_64 but not x32 in the policy, -1 is left to the default as in
	// libseccomp, see resolveX86.
	if e.env.notInTable && len(cands) == 0 && (arch != ArchX86_64 || nr != 0xffffffff) {
		if _, ok := e.env.tbl.Name(arch, d.NR); !ok {
			return Decision{Action: e.env.unknown, Source: DecisionUnknown, Rule: -1}
		}
	}
	return Decision{Action: e.deflt, Source: DecisionDefault, Rule: -1}
}
