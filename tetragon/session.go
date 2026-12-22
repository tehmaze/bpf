package tetragon

import (
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"
)

// A Session evaluates events in the order one Tetragon agent saw them.
//
// matchNamespaceChanges and matchCapabilityChanges compare the process with a
// baseline that the agent keeps per process, and a call that posts an event
// after one of those filters saw a change makes the current state the new
// baseline (see eval_changes.go for the rules and their sources). So the
// verdict for an event depends on the events of the same process before it,
// and a plain Evaluator, which looks at one event on its own, can only
// compare with the baseline of the first exec.
//
// A Session holds the baselines, by node and PID. Pass the events of an agent
// run, or of the runs on several nodes, to Evaluator.EvaluateIn and
// Evaluator.EvaluateAllIn in the order the calls happened (the order of an
// export), and pass the evaluators of all policies the agent ran the same
// Session: the baseline belongs to the process, not to
// a hook or a policy. Evaluating an event twice in one Session gives the
// second evaluation the baseline that the first one left. A Session is safe
// for concurrent use, but concurrent calls give no order.
//
// An event from a fixture file (one with a Name) stands alone: it carries its
// own baseline and neither reads nor changes the Session.
//
// An event whose verdict is unknown, or that lacks the data a changes filter
// needs, can leave the baseline of its process in doubt. From then on, until the process execs, a verdict that depends on that
// baseline is unknown as well.
//
// All hooks that match one event see the baseline from before the event. The
// real order of two programs attached to the same function is not known.
type Session struct {
	mu sync.Mutex

	// procs maps a process to what has been recorded for it.
	procs map[nodePID]*baseline
}

// NewSession returns a Session with no process recorded: the first event of
// a process compares with the baseline of its exec.
func NewSession() *Session {
	return &Session{procs: map[nodePID]*baseline{}}
}

// baseline is what a session recorded for one process after changes filters
// matched. A part is only valid while the exec baseline of the event's
// process is the one it was recorded against; a different one means the PID
// belongs to a new process.
type baseline struct {
	ns       map[string]Namespace
	nsExec   map[string]Namespace
	nsFn     string
	nsAt     time.Time
	caps     *Capabilities
	capsExec *Capabilities
	capsFn   string
	capsAt   time.Time

	// nsDoubt and capsDoubt say why the baseline is not known, or are empty.
	nsDoubt, capsDoubt string
}

// The selector fields that compare with a baseline.
const (
	fieldNamespaceChanges  = "matchNamespaceChanges"
	fieldCapabilityChanges = "matchCapabilityChanges"
)

// doubt says why the baseline that a filter of field compares with is not
// known. It is empty when it is, and for a field that compares with none.
func (c *evalCtx) doubt(field string) string {
	switch {
	case c.base == nil:
	case field == fieldNamespaceChanges:
		return c.base.nsDoubt
	case field == fieldCapabilityChanges:
		return c.base.capsDoubt
	}

	return ""
}

// touched says which baselines the changes filters of a hook marked for an
// update when the call posts.
type touched struct{ ns, caps bool }

// EvaluateIn is Evaluate with the baselines of s: it compares with the
// baseline the agent would hold at this point, and records the update that
// the verdict causes.
func (e *Evaluator) EvaluateIn(s *Session, ev *Event) (*Verdict, error) {
	return e.evaluate(ev, s)
}

// EvaluateAllIn is EvaluateAll with the baselines of s.
func (e *Evaluator) EvaluateAllIn(s *Session, ev *Event) ([]*Verdict, error) {
	return e.evaluateAll(ev, s)
}

// lookup returns a copy of the valid part of what s holds for the process of
// ev, never nil.
func (s *Session) lookup(ev *Event) *baseline {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := &baseline{}

	b := s.procs[nodePID{ev.Node, ev.Process.PID}]
	if b == nil {
		return out
	}

	p := &ev.Process

	if maps.Equal(b.nsExec, p.ExecNamespaces) {
		out.ns, out.nsFn, out.nsAt, out.nsDoubt = b.ns, b.nsFn, b.nsAt, b.nsDoubt
	}

	if capsEqual(b.capsExec, p.ExecCaps) {
		out.caps, out.capsFn, out.capsAt, out.capsDoubt = b.caps, b.capsFn, b.capsAt, b.capsDoubt
	}

	return out
}

// update records the baselines that the posted verdicts of ev replace, and the
// doubt about those that they may have replaced.
func (s *Session) update(ev *Event, vs []*Verdict) {
	var t, may touched

	for _, v := range vs {
		t.ns = t.ns || v.touched.ns
		t.caps = t.caps || v.touched.caps
		may.ns = may.ns || v.mayTouch.ns
		may.caps = may.caps || v.mayTouch.caps
	}

	if t == (touched{}) && may == (touched{}) {
		return
	}

	p := &ev.Process

	s.mu.Lock()
	defer s.mu.Unlock()

	key := nodePID{ev.Node, p.PID}

	b := s.procs[key]
	if b == nil {
		b = &baseline{}
		s.procs[key] = b
	}

	if t.ns && p.Namespaces != nil && p.ExecNamespaces != nil {
		// The agent rewrites every namespace type from the task, not only
		// the listed ones.
		was := p.ExecNamespaces
		if b.ns != nil && maps.Equal(b.nsExec, p.ExecNamespaces) {
			was = b.ns
		}

		merged := maps.Clone(was)
		maps.Copy(merged, p.Namespaces)
		b.ns, b.nsExec, b.nsFn, b.nsAt, b.nsDoubt = merged, maps.Clone(p.ExecNamespaces), ev.Function, ev.Time, ""
	} else if may.ns && (b.nsDoubt == "" || !maps.Equal(b.nsExec, p.ExecNamespaces)) {
		b.ns, b.nsExec, b.nsDoubt = nil, maps.Clone(p.ExecNamespaces), doubtFrom(ev, "namespaces")
	}

	if t.caps && p.CapsKnown && p.ExecCaps != nil {
		// All three sets, whichever one the filter looked at.
		c := cloneCaps(&p.Caps)
		b.caps, b.capsExec, b.capsFn, b.capsAt, b.capsDoubt = &c, ptrTo(cloneCaps(p.ExecCaps)), ev.Function, ev.Time, ""
	} else if may.caps && (b.capsDoubt == "" || !capsEqual(b.capsExec, p.ExecCaps)) {
		b.caps, b.capsExec, b.capsDoubt = nil, nil, doubtFrom(ev, "capabilities")
		if p.ExecCaps != nil {
			b.capsExec = ptrTo(cloneCaps(p.ExecCaps))
		}
	}
}

// doubtFrom is the reason for a baseline in doubt after the call of ev.
func doubtFrom(ev *Event, what string) string {
	call := ev.Function
	if call == "" {
		call = string(ev.Kind)
	}

	return fmt.Sprintf("an earlier %s call of the process (%s) may have made its %s then the new baseline, and it is not known whether it did", call, ev.Time.Format(time.RFC3339Nano), what)
}

func ptrTo[T any](v T) *T { return &v }

func cloneCaps(c *Capabilities) Capabilities {
	return Capabilities{
		Permitted:   slices.Clone(c.Permitted),
		Effective:   slices.Clone(c.Effective),
		Inheritable: slices.Clone(c.Inheritable),
	}
}

func capsEqual(a, b *Capabilities) bool {
	if a == nil || b == nil {
		return a == b
	}

	return maskOfNames(a.Permitted) == maskOfNames(b.Permitted) &&
		maskOfNames(a.Effective) == maskOfNames(b.Effective) &&
		maskOfNames(a.Inheritable) == maskOfNames(b.Inheritable)
}

func maskOfNames(names []string) uint64 {
	m, _ := capMask(names)

	return m
}

// nsBaseline returns the namespaces the changes filter compares with, and a
// short description of where they come from when that is not the exec.
func (c *evalCtx) nsBaseline() (map[string]Namespace, string) {
	if c.base != nil && c.base.ns != nil {
		return c.base.ns, "the state at an earlier " + c.base.nsFn + " call (" + c.base.nsAt.Format(time.RFC3339Nano) + ") that matched a change"
	}

	return c.ev.Process.ExecNamespaces, ""
}

// capsBaseline is nsBaseline for the capability sets.
func (c *evalCtx) capsBaseline() (*Capabilities, string) {
	if c.base != nil && c.base.caps != nil {
		return c.base.caps, "the state at an earlier " + c.base.capsFn + " call (" + c.base.capsAt.Format(time.RFC3339Nano) + ") that matched a change"
	}

	return c.ev.Process.ExecCaps, ""
}

// touchedBy says what the process filters of the hook's selectors mark when
// the event is posted, which makes the agent replace the baseline.
//
// Every selector runs its process filter, in order, whichever selector
// decides: matchBinaries and matchParentBinaries first, then matchPIDs,
// matchNamespaces, matchCapabilities, matchNamespaceChanges and
// matchCapabilityChanges, and a filter that rejects stops that selector. A
// changes filter that reaches its decision marks the call, and nothing
// clears the mark, so a selector that fails later (an argument filter) or
// another selector that posts still leads to the update. The update happens
// where the event is sent: not for a call that is not posted, and not at a
// return probe.
//
// may has what is not certain: all of it when the verdict is unknown, what a
// selector with an unsupported filter would mark, and what depends on a baseline
// that is in doubt already.
func touchedBy(c *evalCtx) (sure, may touched) {
	known := len(c.v.Unknown) == 0
	if known && !c.v.Posted || c.plan.hook.Return {
		return sure, may
	}

	for _, sp := range c.plan.sels {
		if slices.Contains(sp.sel.Unsupported, "macros") {
			// The macros can bring changes filters of their own.
			may.ns, may.caps = true, true
		}

		var ns, caps *check

		// open is set by a filter that the event has no data for: the agent may
		// have stopped there.
		ok, open := true, false

		for _, ck := range sp.checks {
			switch ck.field {
			case fieldNamespaceChanges:
				ns = ck
			case fieldCapabilityChanges:
				caps = ck
			case "matchBinaries", "matchParentBinaries", "matchPIDs", "matchNamespaces", "matchCapabilities":
				if !ok {
					continue
				}

				oc := ck.run(c)
				open = open || oc.missing != ""
				ok = oc.matched || oc.missing != ""
			}
		}

		if !ok {
			continue
		}

		// An unsupported filter can stop the selector before its changes
		// filters, whether or not it is the one that decides.
		certain := known && !open && len(sp.sel.Unsupported) == 0

		if ns != nil && c.doubt(ns.field) != "" {
			may.ns, certain = true, false
		} else if ns != nil {
			oc := ns.run(c)
			sure.ns = sure.ns || certain && oc.touch
			may.ns = may.ns || !certain && oc.touch || oc.missing != ""

			if !oc.matched && oc.missing == "" {
				continue
			}

			certain = certain && oc.missing == ""
		}

		if caps != nil {
			switch oc := caps.run(c); {
			case c.doubt(caps.field) != "" || oc.missing != "":
				may.caps = true
			case oc.touch && certain:
				sure.caps = true
			case oc.touch:
				may.caps = true
			}
		}
	}

	return sure, may
}
