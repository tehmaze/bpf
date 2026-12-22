package tetragon

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Evaluator gives the verdict of one policy for events. It is safe for
// concurrent use once built.
type Evaluator struct {
	policy *Policy

	// hooks has one plan per hook, in the order of Policy.Hooks.
	hooks []*hookPlan

	// monitor is set by the policy-mode option: enforcement actions are
	// reported but not carried out.
	monitor bool
}

// EvalOptions describe how the Tetragon agent runs, where that changes
// verdicts.
type EvalOptions struct {
	// NoKprobeMulti says that kprobes are attached one by one, as with the
	// agent flag --disable-kprobe-multi, the policy option
	// disable-kprobe-multi, or a kernel without kprobe-multi: one older than
	// 5.18, or an arm64 kernel such as 6.12. On arm64 Tetragon also does so
	// for a policy with enforcers or with an Override on a kprobe. The
	// default is Tetragon's default: one kprobe-multi program
	// for all kprobes of a policy.
	NoKprobeMulti bool

	// NoUprobeMulti says that uprobes and USDT probes are attached one by one,
	// as with the agent flag --disable-uprobe-multi, the policy option
	// disable-uprobe-multi, a kernel older than 6.6, or on arm64, where
	// Tetragon does not detect uprobe-multi. The default is Tetragon's default
	// on x86_64: one uprobe-multi program for all uprobes of a policy, and one
	// for all its USDT probes.
	NoUprobeMulti bool
}

// NewEvaluator prepares p for evaluation. It fails when a filter value
// cannot be compiled for its argument type; the error names the position of
// the filter.
func NewEvaluator(p *Policy) (*Evaluator, error) {
	return NewEvaluatorOptions(p, EvalOptions{})
}

// NewEvaluatorOptions is NewEvaluator for an agent that runs as opts says.
func NewEvaluatorOptions(p *Policy, opts EvalOptions) (*Evaluator, error) {
	if p == nil {
		return nil, errors.New("tetragon: nil policy")
	}

	e := &Evaluator{policy: p}

	for _, o := range p.Spec.Options {
		if o.Name == "policy-mode" {
			switch strings.ToLower(o.Value) {
			case "monitor", "monitor_only":
				e.monitor = true
			}
		}

		if o.Value == "" || o.Value == "0" || strings.EqualFold(o.Value, "false") {
			continue
		}

		switch o.Name {
		case "disable-kprobe-multi":
			opts.NoKprobeMulti = true
		case "disable-uprobe-multi":
			opts.NoUprobeMulti = true
		}
	}

	var multi []*Hook
	if !opts.NoKprobeMulti {
		multi = append(multi, p.Spec.KProbes...)
	}

	if !opts.NoUprobeMulti {
		multi = append(multi, p.Spec.UProbes...)
		multi = append(multi, p.Spec.USDTs...)
	}

	bins, maps := sharedMatchBinaries(multi), planMaps(p, opts.NoKprobeMulti, opts.NoUprobeMulti)

	for _, h := range p.Hooks() {
		hp, err := compileHook(p, h, bins, maps)
		if err != nil {
			return nil, err
		}

		e.hooks = append(e.hooks, hp)
	}

	return e, nil
}

// Policy returns the policy being evaluated.
func (e *Evaluator) Policy() *Policy { return e.policy }

// Evaluate returns the verdict for ev. An event that no hook of the policy
// matches gives a Verdict with a nil Hook. When several hooks match, it
// returns the first one that posts the event, or else the first one whose
// verdict is unknown, or else the first one, with a note naming the others;
// EvaluateAll returns them all.
//
// Tetragon decides in this order: the process filters of every selector,
// then the argument filters; the first selector whose filters all match
// decides, and only its actions run. A hook without selectors posts every
// event; a hook whose selectors all fail posts none.
func (e *Evaluator) Evaluate(ev *Event) (*Verdict, error) {
	return e.evaluate(ev, nil)
}

// evaluate is Evaluate with the baselines of a session, which may be nil.
func (e *Evaluator) evaluate(ev *Event, s *Session) (*Verdict, error) {
	vs, err := e.evaluateAll(ev, s)
	if err != nil {
		return nil, err
	}

	pick := vs[0]

	for _, v := range vs {
		if v.Posted {
			pick = v

			break
		}

		if len(v.Unknown) > 0 && len(pick.Unknown) == 0 {
			pick = v
		}
	}

	for _, v := range vs {
		if v != pick {
			posted := fmt.Sprint(v.Posted)
			if len(v.Unknown) > 0 {
				posted = "unknown"
			}

			pick.Notes = append(pick.Notes, fmt.Sprintf("%s also matches the event and is evaluated on its own (posted: %s)", hookPath(v.Hook), posted))
		}
	}

	return pick, nil
}

// EvaluateAll returns one verdict per hook the event belongs to, in policy
// order. Tetragon attaches every hook on its own, so one call can produce an
// event from each hook that posts, and each hook's actions run. An event that
// belongs to no hook gives a single Verdict with a nil Hook.
func (e *Evaluator) EvaluateAll(ev *Event) ([]*Verdict, error) {
	return e.evaluateAll(ev, nil)
}

// evaluateAll is EvaluateAll with the baselines of a session, which may be
// nil.
func (e *Evaluator) evaluateAll(ev *Event, s *Session) ([]*Verdict, error) {
	if ev == nil {
		return nil, errors.New("tetragon: nil event")
	}

	hps := e.findHooks(ev)
	if len(hps) == 0 {
		v := &Verdict{Policy: e.policy.Name, Event: ev, Selector: -1, Monitor: e.monitor}
		v.Notes = append(v.Notes, "no hook of the policy matches the event")

		return []*Verdict{v}, nil
	}

	if ev.Name != "" {
		// An event of a fixture file carries its own baseline.
		s = nil
	}

	var base *baseline
	if s != nil {
		base = s.lookup(ev)
	}

	vs := make([]*Verdict, len(hps))
	for i, hp := range hps {
		vs[i] = e.evaluateHook(ev, hp, base)
	}

	if s != nil {
		s.update(ev, vs)
	}

	return vs, nil
}

// evaluateHook gives the verdict of one hook for ev.
func (e *Evaluator) evaluateHook(ev *Event, hp *hookPlan, base *baseline) *Verdict {
	v := &Verdict{Policy: e.policy.Name, Event: ev, Selector: -1, Monitor: e.monitor, Hook: hp.hook}
	v.Notes = append(v.Notes, hp.notes...)

	c := &evalCtx{ev: ev, plan: hp, v: v, base: base}
	c.args = mapArgs(hp.hook, ev)

	post := true

	if len(hp.sels) == 0 {
		v.Actions = []Action{{Name: ActionPost, Written: string(ActionPost)}}
		v.Action = ActionPost
	} else {
		sp := e.decide(c)
		if sp == nil {
			if base != nil && len(v.Unknown) > 0 {
				_, v.mayTouch = touchedBy(c)
			}

			return v
		}

		acts := sp.sel.MatchActions
		if len(acts) == 0 {
			acts = []Action{{Name: ActionPost, Written: string(ActionPost)}}
		}

		v.Actions = acts
		post, v.Action = e.run(v, acts, false)
	}

	if hp.hook.Return {
		post = e.finishReturn(c, post)
	}

	v.Posted = post

	if len(hp.gates) > 0 {
		// The hook acts on the event, if Tetragon runs it at all.
		v.unknown(hp.gates...)
	}

	if base != nil {
		v.touched, v.mayTouch = touchedBy(c)
	}

	return v
}

// unknown makes v a verdict that is not known for the given reasons. The traces
// of the selectors stay.
func (v *Verdict) unknown(why ...string) {
	*v = Verdict{
		Policy: v.Policy, Event: v.Event, Hook: v.Hook, Monitor: v.Monitor,
		Selector: -1, Selectors: v.Selectors, Unknown: append(v.Unknown, why...), Notes: v.Notes,
	}
}

// decide tries the selectors in order and returns the plan of the first one
// that matches, or nil. It stops, with an unknown verdict, at a selector that
// matches as far as its filters can be evaluated: whether that one or a later
// one decides is not known.
func (e *Evaluator) decide(c *evalCtx) *selPlan {
	v := c.v

	for i, sp := range c.plan.sels {
		tr := SelectorTrace{Selector: sp.sel}
		all := true

		var doubts []string

		for _, ck := range sp.checks {
			if why := c.doubt(ck.field); why != "" {
				tr.Filters = append(tr.Filters, ck.trace(outcome{value: -1, observed: "unknown", note: why}))
				doubts = append(doubts, fmt.Sprintf("selector %d %s: %s", i, ck.field, why))

				continue
			}

			oc := ck.run(c)
			tr.Filters = append(tr.Filters, ck.trace(oc))

			if oc.missing != "" {
				doubts = append(doubts, fmt.Sprintf("selector %d %s[%d]: %s", i, ck.field, ck.index, oc.missing))

				continue
			}

			if oc.note != "" {
				v.Notes = append(v.Notes, fmt.Sprintf("selector %d %s[%d]: %s", i, ck.field, ck.index, oc.note))
			}

			if !oc.matched {
				all = false
			}
		}

		for _, name := range sp.sel.Unsupported {
			tr.Filters = append(tr.Filters, FilterTrace{
				Field:    name,
				Observed: "not supported",
				Value:    -1,
				Pos:      sp.sel.Pos,
			})
		}

		// A filter that fails settles it, whatever the unsupported ones, those
		// with a baseline in doubt and those without data say, except that macros can add
		// values to it.
		open := all && len(sp.sel.Unsupported)+len(doubts) > 0 || slices.Contains(sp.sel.Unsupported, "macros")

		tr.Matched = all && !open
		v.Selectors = append(v.Selectors, tr)

		if open {
			v.Selectors[len(v.Selectors)-1].undecided = true

			if len(sp.sel.Unsupported) > 0 {
				v.unknown(fmt.Sprintf("selector %d uses %s, which cannot be evaluated offline", i, strings.Join(sp.sel.Unsupported, ", ")))
			}

			v.unknown(doubts...)

			return nil
		}

		if all {
			v.Selector = i

			return sp
		}
	}

	return nil
}

// finishReturn applies the return half of a hook with a return probe. post
// is the entry result.
func (e *Evaluator) finishReturn(c *evalCtx, post bool) bool {
	v := c.v

	if c.ev.Return == nil {
		v.Notes = append(v.Notes, "the hook has a return probe and the event has no return value; Tetragon exports an event only when entry and return are merged")

		return false
	}

	if v.Selector < 0 {
		return post
	}

	sp := c.plan.sels[v.Selector]
	tr := &v.Selectors[len(v.Selectors)-1]
	ok := true

	for _, ck := range sp.retChecks {
		oc := ck.run(c)
		tr.Filters = append(tr.Filters, ck.trace(oc))

		if oc.note != "" {
			v.Notes = append(v.Notes, fmt.Sprintf("selector %d %s[%d]: %s", v.Selector, ck.field, ck.index, oc.note))
		}

		if !oc.matched {
			ok = false
		}
	}

	if !ok {
		return false
	}

	if len(sp.sel.MatchReturnActions) > 0 {
		v.ReturnActions = sp.sel.MatchReturnActions

		rpost, last := e.run(v, v.ReturnActions, true)
		v.ReturnAction = last
		post = post && rpost
	}

	return post
}

// Verdict is what a policy does with one event.
type Verdict struct {
	// Policy is the policy name.
	Policy string

	// Event is the event evaluated.
	Event *Event

	// Hook is the hook the event belongs to; nil when the policy has none.
	Hook *Hook

	// Unknown says why the verdict is not known, such as a selector filter that
	// cannot be evaluated offline. It is empty for a verdict that is. When it
	// is set, the fields below say nothing about what Tetragon does: Selector
	// is -1 and the results are unset, though Selectors has the traces.
	Unknown []string

	// Selector is the index of the deciding selector: the first one whose
	// filters all match. It is -1 when no selector matched or the hook has
	// none.
	Selector int

	// Selectors has the trace of each selector, in order, as far as
	// evaluation went.
	Selectors []SelectorTrace

	// Actions are the actions that run, in order. A hook without selectors,
	// or a matching selector without matchActions, posts the event.
	Actions []Action

	// ReturnActions are the matchReturnActions that run on the return
	// probe.
	ReturnActions []Action

	// Action is the action Tetragon reports for the event: the last action
	// that ran, as in the "action" field of the export. It is empty when no
	// action ran.
	Action ActionName

	// ReturnAction is the last return action that ran.
	ReturnAction ActionName

	// Posted reports whether Tetragon exports the event.
	Posted bool

	// Killed reports that an action kills the process.
	Killed bool

	// Signal is the signal an action sends, 0 for none.
	Signal uint32

	// Override reports that an action skips the function and makes it
	// return Errno. On a uprobe whose Override sets registers or a new target,
	// Errno is not the result, and Notes says so.
	Override bool

	// Errno is the error returned under Override.
	Errno int32

	// Monitor reports that the policy runs in monitor mode: enforcement
	// actions are listed and reported in Action, but nothing is enforced,
	// so Killed, Signal and Override stay unset.
	Monitor bool

	// Notes are remarks on the evaluation, such as a value Tetragon would
	// have truncated.
	Notes []string

	// touched is what the changes filters of the hook asked Tetragon to
	// record when the event is posted; see Session.
	touched touched

	// mayTouch is what they may have asked, where that is not certain.
	mayTouch touched
}

// SelectorTrace is how one selector fared.
type SelectorTrace struct {
	// Selector is the selector.
	Selector *Selector

	// Matched reports that all its filters matched.
	Matched bool

	// Filters has one entry per filter, in the order they were checked.
	Filters []FilterTrace

	// undecided is set for the selector that left the verdict unknown.
	undecided bool
}

// FilterTrace is how one filter fared.
type FilterTrace struct {
	// Field is the selector field, such as "matchArgs" or "matchBinaries".
	Field string

	// Index is the filter's position in that field.
	Index int

	// Arg names the argument an argument filter reads, such as
	// "arg 0 (file)"; empty for other filters.
	Arg string

	// Operator is the filter's operator.
	Operator Operator

	// Values are the filter's values, with lists expanded.
	Values []string

	// Observed is the event's value the filter compared, formatted.
	Observed string

	// Matched reports whether the filter matched.
	Matched bool

	// Value is the index in Values of the value that matched, -1 when none
	// did or the operator matches on no single value.
	Value int

	// Note is a remark on this filter, such as the reason it was not
	// evaluated or a rule that made it behave unexpectedly.
	Note string

	// Pos is where the filter is in the policy.
	Pos Pos
}
