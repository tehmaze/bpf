package seccomp

import (
	"cmp"
	"slices"

	"github.com/tehmaze/bpf/cbpf"
)

// Report says what [Policy.CompileReport] did beyond emitting instructions.
// Rules are given by their index in [Policy.Rules] of the policy passed to
// CompileReport. Every list is sorted by rule index, then by the position of
// the architecture in [Policy.Arches], then by system call number, and is nil
// when empty.
//
// The report describes the program as compiled for CompileOptions.Kernel or
// CompileOptions.Features:
// with [FallbackDowngrade], rules are compared by the action they got after
// the downgrade.
type Report struct {
	// Layout is the layout of the returned program: CompileOptions.Layout, or
	// [LayoutCompact] when the binary search did not fit in
	// [cbpf.MaxInstructions].
	Layout Layout

	// Skipped lists the rules left out on an architecture they apply to
	// because their system call name has no entry in the table there
	// ([UnresolvedSkip]). A rule that i386 multiplexes is not skipped on
	// [ArchI386] even when the table has no direct call of that name.
	Skipped []SkippedRule

	// Duplicates lists the rules that repeat an earlier rule on an
	// architecture: they resolve to the same number, have the same conditions
	// once normalised (so conditions that differ only above bit 31 are equal
	// on a 32-bit ABI) and the same action. Each rule of the group but the
	// first is listed, with the first as Other. A rule that is also in
	// Shadowed is not listed here.
	Duplicates []RulePair

	// Shadowed lists the rules that can never decide a call on an
	// architecture, because another rule resolving to the same number wins
	// whenever they match: one with the same normalised conditions and a more
	// restrictive action, or an unconditional one whose action is at least as
	// restrictive when the rule has conditions. The shadowing rule is Other;
	// it is itself not shadowed. The analysis compares rules in pairs and
	// does not look for conditions that other rules cover together, so it
	// misses rules it could in principle prove unreachable.
	//
	// The compiler leaves a rule out of the program when an unconditional
	// rule shadows it. A conditional rule shadowed by one with the same
	// conditions stays in the program, where it is never taken.
	Shadowed []RulePair

	// Stubbed lists the rules whose number the unknown-syscall stub of
	// [UnknownSyscallsErrno] answers before the filter runs, so that the rule
	// is never consulted. This happens when the rule's number lies above the
	// stub's limit: for a call that CompileOptions.Kernel or
	// CompileOptions.Features does not have, and for a call that i386
	// reaches through socketcall or ipc, whose numbers the limit does not
	// take into account.
	Stubbed []StubbedRule

	// Unknown lists, per architecture in the order of [Policy.Arches], the
	// ranges of system call numbers that the filter answers with
	// CompileOptions.UnknownSyscallErrno because of
	// [UnknownSyscallsErrno] or [UnknownSyscallsNotInTable]. Numbers are
	// those the filter compares: unsigned, with [X32SyscallBit] set for
	// [ArchX32]. The ranges of one architecture are ascending and do not
	// touch. Unknown is nil when the mode is off or does nothing, which is
	// the case when DefaultAction already is the errno, or, for
	// UnknownSyscallsErrno, when DefaultAction is allow, log or trace.
	//
	// In the stub of UnknownSyscallsErrno the numbers from 1<<31 to
	// 0xbfffffff, which lack the x32 bit, belong to [ArchX86_64].
	Unknown []NumberRange
}

// SkippedRule is a rule left out on an architecture.
type SkippedRule struct {
	// Rule is the index of the rule in [Policy.Rules].
	Rule int

	// Syscall is the rule's system call name.
	Syscall string

	// Arch is the architecture the name does not resolve on.
	Arch Arch
}

// RulePair is a rule and the rule that makes it redundant on one
// architecture and system call number; see [Report.Duplicates] and
// [Report.Shadowed].
type RulePair struct {
	// Rule is the index of the redundant rule in [Policy.Rules].
	Rule int

	// Other is the index of the rule that is kept or that wins.
	Other int

	// Arch is the architecture the two rules meet on.
	Arch Arch

	// Number is the system call number both rules resolve to on Arch.
	Number uint32
}

// StubbedRule is a rule that the unknown-syscall stub overrides; see
// [Report.Stubbed].
type StubbedRule struct {
	// Rule is the index of the rule in [Policy.Rules].
	Rule int

	// Syscall is the rule's system call name.
	Syscall string

	// Arch is the architecture the rule is overridden on.
	Arch Arch

	// Number is the system call number the rule resolves to on Arch.
	Number uint32
}

// NumberRange is a range of system call numbers on one architecture, from
// First to Last inclusive.
type NumberRange struct {
	Arch  Arch
	First uint32
	Last  uint32
}

// CompileReport is [Policy.CompileWith] that also reports what the compiler
// did: the layout it ended up with, the rules it skipped, the rules that are
// duplicates of or shadowed by other rules, the rules the unknown-syscall stub
// overrides, and the number ranges that get the unknown-syscall errno. The
// program is the one CompileWith returns for the same options. On error the
// report is nil and the error is CompileWith's.
func (p *Policy) CompileReport(opts CompileOptions) ([]cbpf.RawInstruction, *Report, error) {
	prog, rp, layout, err := p.compileWith(opts)
	if err != nil {
		return nil, nil, err
	}
	r := rp.report(opts)
	r.Layout = layout
	return prog, r, nil
}

// reportEntry is a rule resolved to one number on one architecture.
type reportEntry struct {
	rule   int
	action Action
	key    string // condKey of the normalised conditions
}

// shadows reports whether o always wins when e matches: they have the same
// conditions and o is more restrictive, or o has none and is at least as
// restrictive as e.
func (o reportEntry) shadows(e reportEntry) bool {
	if o.rule == e.rule {
		return false
	}
	c := moreRestrictive(o.action, e.action)
	if o.key == e.key {
		return c < 0
	}
	return o.key == "" && c <= 0
}

// report builds the report of p, the policy as compiled with opts, except for
// the layout.
func (p *Policy) report(opts CompileOptions) *Report {
	r := &Report{}
	stub := newUnknownStub(p, opts)
	archPos := map[Arch]int{}
	for i, a := range p.Arches {
		archPos[a] = i
	}
	for _, a := range p.Arches {
		byNR := map[uint32][]reportEntry{}
		for i, rule := range p.Rules {
			ts := ruleTargetsMux(a, rule, opts.Syscalls, opts.Multiplexed)
			if len(ts) == 0 {
				if applies(rule, a) && !p.fromGroup(i) {
					r.Skipped = append(r.Skipped, SkippedRule{Rule: p.origIndex(i), Syscall: rule.Syscall, Arch: a})
				}
				continue
			}
			for _, t := range ts {
				byNR[t.nr] = append(byNR[t.nr], reportEntry{i, rule.Action, condKey(t.conds)})
				if stub.answers(a, t.nr) {
					r.Stubbed = append(r.Stubbed, StubbedRule{Rule: p.origIndex(i), Syscall: rule.Syscall, Arch: a, Number: t.nr})
				}
			}
		}
		for nr, es := range byNR {
			r.pairs(a, nr, es)
		}
		r.Unknown = append(r.Unknown, p.unknownRanges(a, opts, stub, byNR)...)
	}
	if p.groups != nil {
		r.Duplicates = p.originalPairs(r.Duplicates)
		r.Shadowed = p.originalPairs(r.Shadowed)
	}
	sortPairs := func(s []RulePair) {
		slices.SortFunc(s, func(x, y RulePair) int {
			return cmp.Or(cmp.Compare(x.Rule, y.Rule), cmp.Compare(archPos[x.Arch], archPos[y.Arch]), cmp.Compare(x.Number, y.Number), cmp.Compare(x.Other, y.Other))
		})
	}
	sortPairs(r.Duplicates)
	sortPairs(r.Shadowed)
	slices.SortFunc(r.Skipped, func(x, y SkippedRule) int {
		return cmp.Or(cmp.Compare(x.Rule, y.Rule), cmp.Compare(archPos[x.Arch], archPos[y.Arch]))
	})
	slices.SortFunc(r.Stubbed, func(x, y StubbedRule) int {
		return cmp.Or(cmp.Compare(x.Rule, y.Rule), cmp.Compare(archPos[x.Arch], archPos[y.Arch]), cmp.Compare(x.Number, y.Number))
	})
	return r
}

// pairs finds the shadowed rules and then the duplicates among the rules that
// resolve to number nr on a. es is in rule order.
func (r *Report) pairs(a Arch, nr uint32, es []reportEntry) {
	shadowed := make([]bool, len(es))
	for i, e := range es {
		best := -1
		for j, o := range es {
			if !o.shadows(e) {
				continue
			}
			// The most restrictive shadowing rule, an unconditional one
			// first, then the lowest index: it is not shadowed itself.
			if best < 0 || cmp.Or(moreRestrictive(o.action, es[best].action), cmp.Compare(b2i(o.key != ""), b2i(es[best].key != ""))) < 0 {
				best = j
			}
		}
		if best >= 0 {
			shadowed[i] = true
			r.Shadowed = append(r.Shadowed, RulePair{Rule: e.rule, Other: es[best].rule, Arch: a, Number: nr})
		}
	}
	first := map[reportEntry]int{}
	for i, e := range es {
		if shadowed[i] {
			continue
		}
		k := reportEntry{action: e.action, key: e.key}
		f, ok := first[k]
		if !ok {
			first[k] = e.rule
			continue
		}
		if f != e.rule {
			r.Duplicates = append(r.Duplicates, RulePair{Rule: e.rule, Other: f, Arch: a, Number: nr})
		}
	}
}

// unknownRanges returns the numbers of a that the unknown-syscall handling of
// opts answers with its errno. byNR holds the numbers the rules resolve to.
func (p *Policy) unknownRanges(a Arch, opts CompileOptions, stub *unknownStub, byNR map[uint32][]reportEntry) []NumberRange {
	var rs [][2]uint32
	switch {
	case stub != nil:
		rs = stubNumbers(a, stub)
	case opts.UnknownSyscalls == UnknownSyscallsNotInTable && opts.unknownAction() != p.DefaultAction:
		rs = p.holeNumbers(a, opts, byNR)
	}
	slices.SortFunc(rs, func(x, y [2]uint32) int { return cmp.Compare(x[0], y[0]) })
	var out []NumberRange
	for _, x := range rs {
		if n := len(out); n > 0 && uint64(out[n-1].Last)+1 >= uint64(x[0]) {
			out[n-1].Last = max(out[n-1].Last, x[1])
			continue
		}
		out = append(out, NumberRange{Arch: a, First: x[0], Last: x[1]})
	}
	return out
}

// stubNumbers returns the numbers the stub answers as seen from a; see
// compiler.stubRanges, which differs only in giving the numbers from 1<<31 to
// 0xbfffffff to the x32 tree, the one that the filter reaches them in.
func stubNumbers(a Arch, stub *unknownStub) [][2]uint32 {
	last, ok := stub.last[a]
	var out [][2]uint32
	switch a {
	case ArchX86_64:
		if ok {
			out = append(out, [2]uint32{last + 1, X32SyscallBit - 1}, [2]uint32{0x80000000, 0xbfffffff})
		}
	case ArchX32:
		if ok {
			out = append(out, [2]uint32{last + 1, 0x7fffffff}, [2]uint32{0xc0000000, 0xffffffff})
		}
	default:
		if ok && last != 0xffffffff {
			out = append(out, [2]uint32{last + 1, 0xffffffff})
		}
	}
	return out
}

// holeNumbers returns the numbers of a that [UnknownSyscallsNotInTable]
// fails: those without an entry in the table that no rule resolves to, within
// the numbers the filter sends to the section of a (the x86_64 section sees
// the numbers below X32SyscallBit; number -1, which libseccomp lets through
// on an x86_64-only filter, is not a hole).
func (p *Policy) holeNumbers(a Arch, opts CompileOptions, byNR map[uint32][]reportEntry) [][2]uint32 {
	lo, hi := uint64(0), uint64(0xffffffff)
	switch a {
	case ArchX86_64:
		hi = X32SyscallBit - 1
	case ArchX32:
		lo = X32SyscallBit
	}
	var known []uint32
	for _, nr := range opts.Syscalls.numbers(a) {
		known = append(known, uint32(nr))
	}
	for nr := range byNR {
		known = append(known, nr)
	}
	slices.Sort(known)
	known = slices.Compact(known)
	var out [][2]uint32
	next := lo
	for _, nr := range known {
		n := uint64(nr)
		if n < lo {
			continue
		}
		if n > hi {
			break
		}
		if n > next {
			out = append(out, [2]uint32{uint32(next), uint32(n - 1)})
		}
		next = n + 1
	}
	if next <= hi {
		out = append(out, [2]uint32{uint32(next), uint32(hi)})
	}
	return out
}

// originalPairs gives the pairs the indices of the original policy. Two
// members of one group rule make no pair.
func (p *Policy) originalPairs(pairs []RulePair) []RulePair {
	out := pairs[:0]
	for _, x := range pairs {
		x.Rule, x.Other = p.origIndex(x.Rule), p.origIndex(x.Other)
		if x.Rule != x.Other {
			out = append(out, x)
		}
	}
	return out
}
