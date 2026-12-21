package seccomp

import (
	"cmp"
	"errors"
	"fmt"
	"math/bits"
	"slices"
	"sort"

	"github.com/tehmaze/bpf/cbpf"
)

// ErrPolicyTooLarge is wrapped by the error of [Stack] when the rules that
// make the stacked policy exact would be too many.
var ErrPolicyTooLarge = errors.New("seccomp: policy too large")

// ErrNotStackable is wrapped by the error of [Stack] for layers that cannot
// be merged into one policy: layers with different architectures, and on
// [ArchI386] rules of the socketcall and ipc multiplexers that one policy
// cannot keep apart from the calls they carry.
var ErrNotStackable = errors.New("seccomp: layers cannot be stacked")

// maxStackRules bounds the rules Stack writes for one system call on one
// architecture.
const maxStackRules = 4096

// CombineVerdicts returns the verdict the kernel gives a call when several
// filters are installed and they return verdicts, in the order the filters
// were installed (the first is the oldest). The kernel runs every filter and
// keeps the most restrictive action class: kill process, kill thread, trap,
// errno, user notification, trace, log, allow. Between filters that return
// the same class it keeps the verdict of the newest one, whatever its data,
// so two errnos are not ordered by value as the rules of one [Policy] are
// (kernel/seccomp.c, seccomp_run_filters). With no verdicts it returns
// [ActAllow].
func CombineVerdicts(verdicts ...Action) Action {
	ret := ActAllow
	for _, v := range slices.Backward(verdicts) {
		if int32(v&RetActionFull) < int32(ret&RetActionFull) {
			ret = v
		}
	}
	return ret
}

// CompileLayers compiles each layer to a program of its own, for callers
// that install the layers as separate filters, oldest first. The kernel then
// gives each call the verdict [CombineVerdicts] gives for the verdicts of
// the layers, which is the verdict of [Stack] of the same layers.
func CompileLayers(opts CompileOptions, layers ...*Policy) ([][]cbpf.RawInstruction, error) {
	out := make([][]cbpf.RawInstruction, 0, len(layers))
	for i, l := range layers {
		prog, err := l.CompileWith(opts)
		if err != nil {
			return nil, fmt.Errorf("seccomp: layer %d: %w", i, err)
		}
		out = append(out, prog)
	}
	return out, nil
}

// Stack merges layers into one policy that gives every call the verdict the
// kernel gives it when the layers are installed as separate filters in the
// order given (the first is installed first): the verdict [CombineVerdicts]
// computes from the verdicts of the layers. Each layer keeps its own default
// action: a call a layer has no rule for gets that layer's default, and a
// call that one layer allows and another denies is denied.
//
// The layers must have the same architectures (in any order). The stacked
// default action and bad-architecture action are those of the layers
// combined. For each system call that a layer names, the rules of every
// layer for it, together with a guard that stands for the layer's default
// where none of its rules holds (the negation of their conditions), are
// ordered by the precedence of the kernel and made disjoint: each rule of the
// result holds only where no rule before it with another action does. Rules
// with the stacked default action are left out. The rules of the result
// therefore never overlap with different actions, which is what OCI
// runtimes need (libseccomp does not choose the most restrictive of two
// overlapping rules), and their order does not matter.
//
// A negated condition is one condition, except a masked equality, which
// becomes one alternative per bit of its mask. The rules for one call on one
// architecture are limited to 4096; more fail with [ErrPolicyTooLarge].
//
// On [ArchI386] the stacked policy names the socket and SysV IPC calls as the
// layers do, so the multiplexers socketcall and ipc see their rules as
// libseccomp routes them (see [Rule]). Stack checks the verdicts of the
// multiplexers against the layers on every sub-call number and every
// boundary value of the conditions of their rules, and fails with
// [ErrNotStackable] where they differ.
func Stack(layers ...*Policy) (*Policy, error) {
	if len(layers) == 0 {
		return nil, fmt.Errorf("%w: no layers", ErrNotStackable)
	}
	layers = slices.Clone(layers)
	for i, l := range layers {
		if err := l.Validate(); err != nil {
			return nil, fmt.Errorf("seccomp: layer %d: %w", i, err)
		}
		var err error
		if layers[i], err = l.expandGroups(true); err != nil {
			return nil, fmt.Errorf("seccomp: layer %d: %w", i, err)
		}
		if i > 0 && !sameArches(l.Arches, layers[0].Arches) {
			return nil, fmt.Errorf("%w: layer %d has the architectures %v, layer 0 has %v", ErrNotStackable, i, l.Arches, layers[0].Arches)
		}
	}
	defs := make([]Action, len(layers))
	bads := make([]Action, len(layers))
	for i, l := range layers {
		defs[i], bads[i] = l.DefaultAction, l.BadArchAction
	}
	out := &Policy{
		DefaultAction: CombineVerdicts(defs...),
		BadArchAction: CombineVerdicts(bads...),
		Arches:        slices.Clone(layers[0].Arches),
	}

	type key struct {
		name   string
		action Action
		conds  string
	}
	merged := map[key]*Rule{}
	var order []key
	for _, a := range out.Arches {
		for _, name := range stackNames(layers, a) {
			rules, err := stackCall(layers, a, name, out.DefaultAction)
			if err != nil {
				return nil, err
			}
			for _, r := range rules {
				k := key{name, r.Action, condKey(r.Conds)}
				if m, ok := merged[k]; ok {
					m.Arches = append(m.Arches, a)
					continue
				}
				r.Arches = []Arch{a}
				merged[k] = &r
				order = append(order, k)
			}
		}
	}
	for _, k := range order {
		r := *merged[k]
		if coversAll(r.Syscall, r.Arches, out.Arches) {
			r.Arches = nil
		}
		out.Rules = append(out.Rules, r)
	}
	sort.SliceStable(out.Rules, func(i, j int) bool {
		a, b := out.Rules[i], out.Rules[j]
		return cmp.Or(cmp.Compare(a.Syscall, b.Syscall), moreRestrictive(a.Action, b.Action), cmp.Compare(condKey(a.Conds), condKey(b.Conds))) < 0
	})
	if err := checkStackedMux(layers, out); err != nil {
		return nil, err
	}
	return out, nil
}

func sameArches(a, b []Arch) bool {
	if len(a) != len(b) {
		return false
	}
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	return true
}

// coversAll reports whether arches holds every architecture of all that has
// the call.
func coversAll(name string, arches, all []Arch) bool {
	for _, a := range all {
		if _, ok := a.Syscall(name); ok && !slices.Contains(arches, a) {
			return false
		}
	}
	return true
}

// stackNames lists the calls the rules of the layers name on a, sorted.
func stackNames(layers []*Policy, a Arch) []string {
	seen := map[string]bool{}
	for _, l := range layers {
		for _, r := range l.Rules {
			if applies(r, a) {
				if _, ok := a.Syscall(r.Syscall); ok {
					seen[r.Syscall] = true
				}
			}
		}
	}
	names := make([]string, 0, len(seen))
	for n := range seen {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

func applies(r Rule, a Arch) bool { return len(r.Arches) == 0 || slices.Contains(r.Arches, a) }

// stackCand is a rule of one layer for one call, or the guard that stands for
// the layer's default.
type stackCand struct {
	layer  int
	action Action
	conds  []Cond
}

// stackCall works out the disjoint rules for one call on one architecture.
func stackCall(layers []*Policy, a Arch, name string, def Action) ([]Rule, error) {
	narrow := is32bit(a)
	var cands []stackCand
	for i, l := range layers {
		var alts [][]Cond
		always := false
		for _, r := range l.Rules {
			if r.Syscall != name || !applies(r, a) {
				continue
			}
			conds := stackNorm(r.Conds)
			cands = append(cands, stackCand{i, r.Action, conds})
			alts = append(alts, conds)
			if len(conds) == 0 {
				always = true
			}
		}
		if always {
			continue
		}
		// The guard: the default where no rule of the layer holds.
		guard := [][]Cond{nil}
		for _, alt := range alts {
			var err error
			if guard, err = subtract(guard, alt, narrow); err != nil {
				return nil, fmt.Errorf("%w: %s on %v", err, name, a)
			}
		}
		for _, g := range guard {
			cands = append(cands, stackCand{i, l.DefaultAction, g})
		}
	}
	// The order in which the kernel and each layer decide: the class first,
	// then the newest layer, then within a layer the smaller value.
	sort.SliceStable(cands, func(i, j int) bool {
		x, y := cands[i], cands[j]
		return cmp.Or(cmp.Compare(actionRank(x.action), actionRank(y.action)), cmp.Compare(y.layer, x.layer), cmp.Compare(uint32(x.action), uint32(y.action))) < 0
	})
	var out []Rule
	seen := map[string]bool{}
	for j, c := range cands {
		terms := [][]Cond{c.conds}
		for _, prev := range cands[:j] {
			if prev.action == c.action {
				continue
			}
			var err error
			if terms, err = subtract(terms, prev.conds, narrow); err != nil {
				return nil, fmt.Errorf("%w: %s on %v", err, name, a)
			}
			if len(terms) == 0 {
				break
			}
		}
		if c.action == def {
			continue
		}
		for _, t := range terms {
			k := fmt.Sprintf("%x %s", uint32(c.action), condKey(t))
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, Rule{Syscall: name, Action: c.action, Conds: t})
		}
		if len(out) > maxStackRules {
			return nil, fmt.Errorf("%w: more than %d rules for %s on %v", ErrPolicyTooLarge, maxStackRules, name, a)
		}
	}
	return out, nil
}

// stackNorm puts conditions in a canonical form that keeps their meaning:
// width 64 is 0, and a masked equality keeps only the bits of its datum
// under the mask.
func stackNorm(conds []Cond) []Cond {
	out := make([]Cond, len(conds))
	for i, c := range conds {
		if c.Width == 64 {
			c.Width = 0
		}
		if c.Op == OpMaskedEqual {
			c.ValueTwo &= c.Value
		} else {
			c.ValueTwo = 0
		}
		out[i] = c
	}
	return out
}

// subtract returns the alternatives of terms with the conjunction sub taken
// out: each term t becomes t AND NOT sub, which is one term per negated
// condition of sub. Terms that cannot hold are dropped.
func subtract(terms [][]Cond, sub []Cond, narrow bool) ([][]Cond, error) {
	if len(sub) == 0 {
		return nil, nil
	}
	var out [][]Cond
	for _, t := range terms {
		if condsDisjoint(t, sub, narrow) {
			out = append(out, t)
			continue
		}
		for _, c := range sub {
			for _, n := range negate(c, narrow) {
				nt, ok := simplify(append(slices.Clone(t), n), narrow)
				if ok {
					out = append(out, nt)
				}
			}
		}
		if len(out) > maxStackRules {
			return nil, fmt.Errorf("%w: more than %d alternatives", ErrPolicyTooLarge, maxStackRules)
		}
	}
	return out, nil
}

// condMask is the part of a value a condition compares.
func condMask(c Cond, narrow bool) uint64 {
	if narrow || c.Width == 32 {
		return 0xffffffff
	}
	return ^uint64(0)
}

// negate returns conditions whose disjunction holds exactly where c does not.
func negate(c Cond, narrow bool) []Cond {
	n := c
	switch c.Op {
	case OpEqual:
		n.Op = OpNotEqual
	case OpNotEqual:
		n.Op = OpEqual
	case OpLessThan:
		n.Op = OpGreaterEqual
	case OpGreaterEqual:
		n.Op = OpLessThan
	case OpLessEqual:
		n.Op = OpGreaterThan
	case OpGreaterThan:
		n.Op = OpLessEqual
	case OpMaskedEqual:
		m := c.Value & condMask(c, narrow)
		if m == condMask(c, narrow) {
			// A mask over every compared bit is an equality.
			return []Cond{{Arg: c.Arg, Op: OpNotEqual, Value: c.ValueTwo & m, Width: c.Width}}
		}
		out := make([]Cond, 0, bits.OnesCount64(m))
		for m != 0 {
			b := uint64(1) << bits.TrailingZeros64(m)
			m &^= b
			out = append(out, Cond{Arg: c.Arg, Op: OpMaskedEqual, Value: b, ValueTwo: ^c.ValueTwo & b, Width: c.Width})
		}
		return out
	}
	return []Cond{n}
}

// condsDisjoint reports whether no argument values satisfy both a and b, as
// far as pairs of their conditions show.
func condsDisjoint(a, b []Cond, narrow bool) bool {
	for _, x := range a {
		for _, y := range b {
			if x.Arg == y.Arg && condsExclude(x, y, narrow) {
				return true
			}
		}
	}
	return false
}

// condHoldsAt reports whether the argument value v satisfies c, with the
// width of c and the architecture.
func condHoldsAt(c Cond, v uint64, narrow bool) bool {
	m := condMask(c, narrow)
	c.Value &= m
	c.ValueTwo &= m
	return condHolds(c, v&m)
}

// condsExclude reports whether no value satisfies both conditions on one
// argument. It knows the cases that matter for stacking: equality against
// anything, masked equalities against each other, and orderings with
// disjoint ranges. Conditions of different widths are taken to overlap.
func condsExclude(x, y Cond, narrow bool) bool {
	if condMask(x, narrow) != condMask(y, narrow) {
		return false
	}
	m := condMask(x, narrow)
	if y.Op == OpEqual {
		x, y = y, x
	}
	if x.Op == OpEqual {
		return !condHoldsAt(y, x.Value&m, narrow)
	}
	if x.Op == OpMaskedEqual && y.Op == OpMaskedEqual {
		return (x.ValueTwo^y.ValueTwo)&x.Value&y.Value&m != 0
	}
	lo1, hi1, ok1 := condRange(x, m)
	lo2, hi2, ok2 := condRange(y, m)
	return ok1 && ok2 && (lo1 > hi2 || lo2 > hi1)
}

// condRange gives the values an ordering condition holds for, as an
// inclusive range; ok is false for other operators and for an empty range.
func condRange(c Cond, m uint64) (lo, hi uint64, ok bool) {
	v := c.Value & m
	switch c.Op {
	case OpLessThan:
		if v == 0 {
			return 1, 0, true // empty
		}
		return 0, v - 1, true
	case OpLessEqual:
		return 0, v, true
	case OpGreaterThan:
		if v == m {
			return 1, 0, true
		}
		return v + 1, m, true
	case OpGreaterEqual:
		return v, m, true
	}
	return 0, 0, false
}

// simplify removes conditions that others on the same argument imply, and
// reports false when two of them cannot hold together.
func simplify(conds []Cond, narrow bool) ([]Cond, bool) {
	for i, x := range conds {
		if lo, hi, ok := condRange(x, condMask(x, narrow)); ok && lo > hi {
			return nil, false
		}
		for _, y := range conds[i+1:] {
			if x.Arg == y.Arg && condsExclude(x, y, narrow) {
				return nil, false
			}
		}
	}
	out := make([]Cond, 0, len(conds))
	for i, x := range conds {
		redundant := false
		for j, y := range conds {
			if i == j || x.Arg != y.Arg || condMask(x, narrow) != condMask(y, narrow) {
				continue
			}
			m := condMask(x, narrow)
			switch {
			case x.Op == y.Op && x.Value&m == y.Value&m && x.ValueTwo&m == y.ValueTwo&m:
				redundant = j < i // keep the first of equal conditions
			case y.Op == OpEqual:
				// x holds at the one value y allows.
				redundant = condHoldsAt(x, y.Value, narrow)
			case x.Op == OpNotEqual:
				// y already leaves out the value x excludes.
				redundant = !condHoldsAt(y, x.Value, narrow)
			}
			if redundant {
				break
			}
		}
		if !redundant {
			out = append(out, x)
		}
	}
	out = mergeMasked(out, narrow)
	slices.SortFunc(out, func(a, b Cond) int {
		return cmp.Or(cmp.Compare(a.Arg, b.Arg), cmp.Compare(a.Op, b.Op), cmp.Compare(a.Value, b.Value), cmp.Compare(a.ValueTwo, b.ValueTwo), cmp.Compare(a.Width, b.Width))
	})
	return out, true
}

// checkStackedMux makes sure the stacked policy gives the i386 multiplexers
// the verdicts of the layers. A rule for a socket or IPC call also applies
// to its multiplexer there, so the rules Stack writes per name reach the
// multiplexer too. With unconditional rules for those calls the verdict of a
// multiplexer depends on its sub-call number alone, and every number is
// compared; conditional rules for them, which libseccomp tests against the
// wrong arguments (see [Rule]), are refused.
func checkStackedMux(layers []*Policy, stacked *Policy) error {
	if !slices.Contains(stacked.Arches, ArchI386) {
		return nil
	}
	carried := map[uint32]bool{} // multiplexers whose calls a layer names
	for _, l := range layers {
		for _, r := range l.Rules {
			if m, ok := i386Mux[r.Syscall]; ok && applies(r, ArchI386) {
				if len(r.Conds) > 0 {
					return fmt.Errorf("%w: a rule for %s has conditions, and i386 routes %s through %s, where they test other arguments; limit the rule to other architectures",
						ErrNotStackable, r.Syscall, r.Syscall, muxName(m.nr))
				}
				carried[m.nr] = true
			}
		}
	}
	for _, l := range layers {
		for _, r := range l.Rules {
			nr, ok := ArchI386.Syscall(r.Syscall)
			if ok && carried[uint32(nr)] && len(r.Conds) > 0 && applies(r, ArchI386) {
				return fmt.Errorf("%w: a rule for %s has conditions, and the layers also name calls that i386 routes through it",
					ErrNotStackable, r.Syscall)
			}
		}
	}
	for mux := range carried {
		maxCall := uint64(0)
		for _, m := range i386Mux {
			if m.nr == mux {
				maxCall = max(maxCall, m.call)
			}
		}
		for c := uint64(0); c <= maxCall+1; c++ {
			d := &Data{NR: int32(mux), Arch: ArchI386.AuditArch(), Args: [6]uint64{c}}
			verdicts := make([]Action, len(layers))
			for i, l := range layers {
				verdicts[i] = l.Evaluate(ArchI386, d)
			}
			if want, got := CombineVerdicts(verdicts...), stacked.Evaluate(ArchI386, d); want != got {
				return fmt.Errorf("%w: on i386, %s(%d, ...) gets %v from the layers and %v from one policy, because the rules of the calls it carries also apply to it there; name the calls and %s consistently in the layers, or leave i386 out",
					ErrNotStackable, muxName(mux), c, want, got, muxName(mux))
			}
		}
	}
	return nil
}

func muxName(nr uint32) string {
	if nr == i386IPC {
		return "ipc"
	}
	return "socketcall"
}

// mergeMasked joins the masked equalities on one argument into one:
// (arg & m1) == v1 and (arg & m2) == v2 hold together exactly when
// (arg & (m1|m2)) == (v1|v2), once simplify has made sure they agree on the
// bits they share. libseccomp takes one comparison per argument and rule.
func mergeMasked(conds []Cond, narrow bool) []Cond {
	out := conds[:0:0]
	at := map[[2]uint64]int{} // argument and mask class -> index in out
	for _, c := range conds {
		if c.Op != OpMaskedEqual {
			out = append(out, c)
			continue
		}
		k := [2]uint64{uint64(c.Arg), condMask(c, narrow)}
		if i, ok := at[k]; ok {
			out[i].Value |= c.Value
			out[i].ValueTwo = (out[i].ValueTwo & out[i].Value) | (c.ValueTwo & c.Value)
			continue
		}
		at[k] = len(out)
		out = append(out, c)
	}
	return out
}
