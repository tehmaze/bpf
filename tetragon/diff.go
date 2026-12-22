package tetragon

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// DefaultDiffMax is the number of events Diff generates for one hook when
// DiffOptions.MaxPerIdentity is zero.
const DefaultDiffMax = 200

// DiffOptions control Diff.
type DiffOptions struct {
	// Eval says how the agent runs, for both policies.
	Eval EvalOptions

	// MaxPerIdentity caps the events generated for one hook identity (one
	// kprobe function or one tracepoint); zero means DefaultDiffMax. When the
	// cap cuts a hook short, the report says so in Notes.
	MaxPerIdentity int
}

// Outcome is what a policy does with an event: the part of a [Verdict] that
// shows from outside. The deciding selector and the evaluation trace are not
// part of it, so two policies that order their selectors differently but act
// the same have equal outcomes.
type Outcome struct {
	// Matched reports that a hook of the policy belongs to the event.
	Matched bool

	// Hook names the deciding hook, such as "spec.kprobes[0]"; empty when
	// none matched.
	Hook string

	// Selector is the deciding selector, -1 for none. It is shown but not
	// compared.
	Selector int

	// Posted reports that the event is exported.
	Posted bool

	// Action and ReturnAction are the last actions that ran.
	Action, ReturnAction ActionName

	// Killed, Signal, Override and Errno are the enforcement results.
	Killed bool

	// Signal is the signal an action sends, 0 for none.
	Signal uint32

	// Override reports that the call returns Errno instead of running.
	Override bool

	// Errno is the error returned under Override.
	Errno int32
}

// Diff dimension names, as listed in Counterexample.Diffs.
const (
	DiffPosted       = "posted"
	DiffAction       = "action"
	DiffReturnAction = "returnAction"
	DiffKilled       = "killed"
	DiffSignal       = "signal"
	DiffOverride     = "override"
	DiffErrno        = "errno"
)

// Compare lists the dimensions in which two outcomes differ. Whether a hook
// matched is not one of them: a hook whose selectors all fail does nothing,
// like a missing hook.
func (o Outcome) Compare(other Outcome) []string {
	var d []string

	if o.Posted != other.Posted {
		d = append(d, DiffPosted)
	}

	if o.Action != other.Action {
		d = append(d, DiffAction)
	}

	if o.ReturnAction != other.ReturnAction {
		d = append(d, DiffReturnAction)
	}

	if o.Killed != other.Killed {
		d = append(d, DiffKilled)
	}

	if o.Signal != other.Signal {
		d = append(d, DiffSignal)
	}

	if o.Override != other.Override {
		d = append(d, DiffOverride)
	}

	if o.Override && other.Override && o.Errno != other.Errno {
		d = append(d, DiffErrno)
	}

	return d
}

// String describes the outcome on one line.
func (o Outcome) String() string {
	if !o.Matched {
		return "no hook matches"
	}

	parts := []string{o.Hook}

	if o.Selector >= 0 {
		parts = append(parts, fmt.Sprintf("selector %d", o.Selector))
	}

	if o.Posted {
		parts = append(parts, "posted")
	} else {
		parts = append(parts, "not posted")
	}

	if o.Action != "" {
		parts = append(parts, "action "+string(o.Action))
	}

	if o.ReturnAction != "" {
		parts = append(parts, "return action "+string(o.ReturnAction))
	}

	if o.Killed {
		parts = append(parts, "killed")
	}

	if o.Signal != 0 {
		parts = append(parts, fmt.Sprintf("signal %d", o.Signal))
	}

	if o.Override {
		parts = append(parts, fmt.Sprintf("override errno %d", o.Errno))
	}

	return strings.Join(parts, ", ")
}

// outcomeOf reduces the verdict of one policy for one event.
func outcomeOf(v *Verdict) Outcome {
	o := Outcome{Selector: -1}
	if v.Hook == nil {
		return o
	}

	o.Matched = true
	o.Hook = hookPath(v.Hook)
	o.Selector = v.Selector
	o.Posted = v.Posted
	o.Action, o.ReturnAction = v.Action, v.ReturnAction
	o.Killed, o.Signal = v.Killed, v.Signal
	o.Override, o.Errno = v.Override, v.Errno

	return o
}

// Counterexample is an event on which the two policies act differently.
type Counterexample struct {
	// Identity names the hook the event belongs to, such as
	// "kprobe __x64_sys_openat".
	Identity string

	// Event is the event. Evaluating it with both policies reproduces A, B
	// and Diffs.
	Event *Event

	// Changes lists what the event sets apart from the neutral values that
	// every generated event starts from, such as `arg 1 (string) = "/etc/shadow"`.
	Changes []string

	// A and B are what the first and the second policy do with the event.
	A, B Outcome

	// Diffs names the dimensions in which A and B differ (the Diff
	// constants).
	Diffs []string

	// Count is how many generated events differ the same way on this hook;
	// Event is the first of them.
	Count int
}

// DiffReport is the result of Diff.
type DiffReport struct {
	// Same reports that the policies agreed on every generated event, so it is
	// false when any is Undecided. It is not a proof that they are equivalent:
	// see Diff.
	Same bool

	// Generated is the number of events evaluated with both policies.
	Generated int

	// Identities names the hooks the events were generated for.
	Identities []string

	// Undecided is the number of events that were not compared, because the
	// verdict of one of the policies is not known; see Verdict.Unknown. Notes
	// has the reasons.
	Undecided int

	// Counterexamples are the events on which the policies differ, one per
	// hook and kind of difference.
	Counterexamples []*Counterexample

	// SkippedDims lists the filters for which no events could be generated,
	// such as a filter on a socket argument. The policies may differ in
	// ways the search did not look at.
	SkippedDims []string

	// Capped reports that the per-identity event cap cut the search short for
	// at least one hook: even where the policies agreed, events beyond the cap
	// went unexamined. DiffOptions.MaxPerIdentity raises the cap, and Notes
	// name the hooks that were cut short.
	Capped bool

	// Notes are remarks on the search, such as a cap that cut it short.
	Notes []string
}

// Diff looks for an event on which the policies a and b act differently.
//
// It is a bounded counterexample search, not a proof of equivalence. For each
// hook that either policy attaches, Diff builds events from the values the
// filters of both policies name (argument values, binaries, PIDs,
// namespaces, capabilities) and the values just beside them, evaluates both
// policies on each, and reports the events where the outcomes differ. One
// dimension varies at a time, from a neutral event and from an event that
// satisfies each selector, so the number of events grows linearly with the
// number of filter values. When no event differs the policies agree on
// everything that was generated, which says nothing about events the search
// did not build: filters on socket, bytes and capability arguments, the
// changes filters, and combinations of several varied dimensions are not
// explored.
//
// Which outcome a policy has for an event follows the rule of Evaluator.Evaluate
// and of "bpf-tracing test": a hook that matches the event wins over one that
// does not, and among matching hooks one that posts wins.
func Diff(a, b *Policy, opts DiffOptions) (*DiffReport, error) {
	if a == nil || b == nil {
		return nil, errors.New("tetragon: nil policy")
	}

	ea, err := NewEvaluatorOptions(a, opts.Eval)
	if err != nil {
		return nil, fmt.Errorf("first policy: %w", err)
	}

	eb, err := NewEvaluatorOptions(b, opts.Eval)
	if err != nil {
		return nil, fmt.Errorf("second policy: %w", err)
	}

	limit := opts.MaxPerIdentity
	if limit <= 0 {
		limit = DefaultDiffMax
	}

	r := &DiffReport{}

	for _, id := range identities(a, b) {
		r.Identities = append(r.Identities, id.desc)

		if err := diffIdentity(r, id, ea, eb, limit); err != nil {
			return nil, err
		}
	}

	r.Same = len(r.Counterexamples) == 0 && r.Undecided == 0

	return r, nil
}

// diffIdentity generates the events of one hook identity and compares the
// policies on them.
func diffIdentity(r *DiffReport, id *identity, ea, eb *Evaluator, limit int) error {
	g := newGen(id)
	g.collect()

	r.SkippedDims = append(r.SkippedDims, g.skipped...)
	r.Notes = append(r.Notes, g.notes...)

	seen := map[string]bool{}
	found := map[string]*Counterexample{}
	count := 0
	capped := false

	emit := func(spec []*cand) (bool, error) {
		sig := specKey(spec)
		if seen[sig] {
			return true, nil
		}

		if count >= limit {
			capped = true

			return false, nil
		}

		seen[sig] = true
		count++

		ev, changes := g.build(spec)

		va, err := ea.Evaluate(ev)
		if err != nil {
			return false, fmt.Errorf("first policy: %w", err)
		}

		vb, err := eb.Evaluate(ev)
		if err != nil {
			return false, fmt.Errorf("second policy: %w", err)
		}

		if len(va.Unknown)+len(vb.Unknown) > 0 {
			r.Undecided++

			for _, why := range append(slices.Clone(va.Unknown), vb.Unknown...) {
				if n := fmt.Sprintf("%s: not compared on every event: %s", id.desc, why); !slices.Contains(r.Notes, n) {
					r.Notes = append(r.Notes, n)
				}
			}

			return true, nil
		}

		oa, ob := outcomeOf(va), outcomeOf(vb)

		d := oa.Compare(ob)
		if len(d) == 0 {
			return true, nil
		}

		key := strings.Join(d, ",") + "|" + oa.String() + "|" + ob.String()
		if c := found[key]; c != nil {
			c.Count++

			return true, nil
		}

		c := &Counterexample{Identity: id.desc, Event: ev, Changes: changes, A: oa, B: ob, Diffs: d, Count: 1}
		found[key] = c
		r.Counterexamples = append(r.Counterexamples, c)

		return true, nil
	}

	for _, base := range g.bases() {
		for _, spec := range g.variants(base) {
			ok, err := emit(spec)
			if err != nil {
				return err
			}

			if !ok {
				break
			}
		}

		if capped {
			break
		}
	}

	r.Generated += count

	if capped {
		r.Capped = true
		r.Notes = append(r.Notes, fmt.Sprintf("%s: stopped at %d events; raise the cap to look further", id.desc, limit))
	}

	return nil
}

func specKey(spec []*cand) string {
	var sb strings.Builder

	for _, c := range spec {
		if c != nil {
			sb.WriteString(c.key)
		}

		sb.WriteByte('\x00')
	}

	return sb.String()
}

// identity is one hook as events see it: a kprobe function or a tracepoint,
// with the hooks of both policies that attach to it.
type identity struct {
	key  string
	desc string

	// kind is the hook kind; fn, subsystem and event are what an event
	// names.
	kind              HookKind
	fn, subsystem, ev string

	// path and symbol name a uprobe.
	path, symbol string

	// path, provider and probe name a USDT probe.
	provider, probe string

	a, b []*Hook
	pa   *Policy
	pb   *Policy
}

// identities collects the hook identities of a and then b, in order.
func identities(a, b *Policy) []*identity {
	var out []*identity

	index := map[string]*identity{}

	add := func(p *Policy, side int) {
		for _, h := range p.Hooks() {
			for _, id := range hookIdentities(h) {
				cur := index[id.key]
				if cur == nil {
					cur = id
					cur.pa, cur.pb = a, b
					index[id.key] = cur
					out = append(out, cur)
				}

				if side == 0 {
					cur.a = append(cur.a, h)
				} else {
					cur.b = append(cur.b, h)
				}
			}
		}
	}

	add(a, 0)
	add(b, 1)

	return out
}

func hookIdentities(h *Hook) []*identity {
	if h.Kind == HookTracepoint {
		return []*identity{{
			key:  "tracepoint:" + h.Subsystem + "/" + h.Event,
			desc: "tracepoint " + h.Subsystem + "/" + h.Event,
			kind: HookTracepoint, subsystem: h.Subsystem, ev: h.Event,
		}}
	}

	if h.Kind == HookUprobe {
		return uprobeIdentities(h)
	}

	if h.Kind == HookUSDT {
		return []*identity{{
			key:  "usdt:" + h.Path + "\x00" + h.Provider + "\x00" + h.Probe,
			desc: "USDT probe " + hookName(h),
			kind: HookUSDT, path: h.Path, provider: h.Provider, probe: h.Probe,
		}}
	}

	if h.Kind == HookLSM {
		return []*identity{{
			key:  "lsm:" + h.Call,
			desc: "LSM hook " + h.Call,
			kind: HookLSM, fn: h.Call,
		}}
	}

	calls := h.Calls
	if len(calls) == 0 && h.Call != "" {
		calls = []string{h.Call}
	}

	var out []*identity

	for _, c := range calls {
		key := c
		if h.Syscall {
			key = normSyscall(c)
		}

		out = append(out, &identity{key: "kprobe:" + key, desc: "kprobe " + c, kind: HookKprobe, fn: c})
	}

	return out
}

// uprobeIdentities gives a uprobe one identity per symbol, or one for the
// path when it attaches by offset or address.
func uprobeIdentities(h *Hook) []*identity {
	if len(h.Symbols) == 0 {
		return []*identity{{
			key:  "uprobe:" + h.Path + "\x00",
			desc: "uprobe " + h.Path,
			kind: HookUprobe, path: h.Path,
		}}
	}

	out := make([]*identity, 0, len(h.Symbols))

	for _, s := range h.Symbols {
		out = append(out, &identity{
			key:  "uprobe:" + h.Path + "\x00" + s,
			desc: "uprobe " + h.Path + " " + s,
			kind: HookUprobe, path: h.Path, symbol: s,
		})
	}

	return out
}

// richest returns the hook with the most arguments; the first on a tie.
func (id *identity) richest() *Hook {
	var best *Hook

	for _, h := range slices.Concat(id.a, id.b) {
		if best == nil || len(h.Args) > len(best.Args) {
			best = h
		}
	}

	return best
}
