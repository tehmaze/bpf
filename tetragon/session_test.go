package tetragon

import (
	"strings"
	"testing"
)

func nsSel(op Operator, values ...string) *Selector {
	return &Selector{MatchNamespaceChanges: []ChangesFilter{{Operator: op, Values: values}}}
}

func capSel(typ string, values ...string) *Selector {
	return &Selector{MatchCapabilityChanges: []CapabilityFilter{{Type: typ, Operator: OpIn, Values: values}}}
}

func newEval(t *testing.T, hooks ...*Hook) *Evaluator {
	t.Helper()

	ev, err := NewEvaluator(policyOf("p", hooks...))
	if err != nil {
		t.Fatal(err)
	}

	return ev
}

func hookMsg(h *Hook, msg string) *Hook {
	h.Message = msg

	return h
}

func TestSessionNamespaceBaseline(t *testing.T) {
	ev := newEval(t,
		hookMsg(kprobe("fa", nil, nsSel(OpIn, "Uts")), "A"),
		hookMsg(kprobe("fb", nil, nsSel(OpIn, "Uts")), "B"),
		hookMsg(kprobe("fc", nil, nsSel(OpIn, "Net")), "C"),
	)

	// The process changed uts and net since its exec.
	changed := func(fn string) *Event {
		e := resetEvent(fn, 9)
		e.Process.Namespaces["net"] = Namespace{Inum: 12}

		return e
	}

	t.Run("one event on its own compares with the exec", func(t *testing.T) {
		for range 2 {
			if got := postedHooks(t, ev, nil, changed("fa")); got != "[A]" {
				t.Errorf("posted %s", got)
			}
		}
	})

	t.Run("a match is reported once, by any hook, for every namespace", func(t *testing.T) {
		s := NewSession()

		for _, c := range []struct{ fn, want string }{
			{"fa", "[A]"}, {"fa", "[]"}, {"fb", "[]"}, {"fc", "[]"},
		} {
			if got := postedHooks(t, ev, s, changed(c.fn)); got != c.want {
				t.Errorf("%s: posted %s, want %s", c.fn, got, c.want)
			}
		}
	})

	t.Run("another type is still reported by its own hook first", func(t *testing.T) {
		s := NewSession()

		if got := postedHooks(t, ev, s, changed("fc")); got != "[C]" {
			t.Errorf("posted %s", got)
		}

		if got := postedHooks(t, ev, s, changed("fa")); got != "[]" {
			t.Errorf("uts after the whole state was taken: posted %s", got)
		}
	})

	t.Run("a further change is reported again", func(t *testing.T) {
		s := NewSession()
		postedHooks(t, ev, s, changed("fa"))

		again := changed("fa")
		again.Process.Namespaces["uts"] = Namespace{Inum: 10}

		if got := postedHooks(t, ev, s, again); got != "[A]" {
			t.Errorf("posted %s", got)
		}
	})

	t.Run("processes do not share a baseline", func(t *testing.T) {
		s := NewSession()
		postedHooks(t, ev, s, changed("fa"))

		other := changed("fa")
		other.Process.PID = 200

		if got := postedHooks(t, ev, s, other); got != "[A]" {
			t.Errorf("posted %s", got)
		}
	})

	t.Run("nodes do not share a baseline", func(t *testing.T) {
		s := NewSession()
		postedHooks(t, ev, s, changed("fa"))

		other := changed("fa")
		other.Node = "other"

		if got := postedHooks(t, ev, s, other); got != "[A]" {
			t.Errorf("posted %s", got)
		}
	})

	t.Run("a reused pid starts over", func(t *testing.T) {
		s := NewSession()
		postedHooks(t, ev, s, changed("fa"))

		reborn := changed("fa")
		reborn.Process.ExecNamespaces["uts"] = Namespace{Inum: 5}

		if got := postedHooks(t, ev, s, reborn); got != "[A]" {
			t.Errorf("posted %s", got)
		}
	})

	t.Run("the explanation names where the baseline came from", func(t *testing.T) {
		s := NewSession()
		postedHooks(t, ev, s, changed("fa"))

		again := changed("fa")
		again.Process.Namespaces["uts"] = Namespace{Inum: 10}

		v, err := ev.EvaluateIn(s, again)
		if err != nil {
			t.Fatal(err)
		}

		out := explainString(v)
		if !strings.Contains(out, "earlier match") || !strings.Contains(out, "earlier fa call") {
			t.Errorf("no mention of the earlier match:\n%s", out)
		}
	})
}

func TestSessionBaselineUpdateNeedsAPostedCall(t *testing.T) {
	mk := func(sels ...*Selector) *Evaluator {
		return newEval(t,
			hookMsg(kprobe("fprobe", nil, nsSel(OpIn, "Uts")), "probe"),
			hookMsg(kprobe("fx", []Arg{arg(0, "string")}, sels...), "X"),
		)
	}

	cases := []struct {
		name string
		ev   *Evaluator
		want string
	}{
		{"posted", mk(nsSel(OpIn, "Uts")), "[]"},
		{
			"NoPost",
			mk(func() *Selector { s := nsSel(OpIn, "Uts"); s.MatchActions = []Action{act(ActionNoPost)}; return s }()),
			"[probe]",
		},
		{
			"arguments reject every selector",
			mk(func() *Selector {
				s := nsSel(OpIn, "Uts")
				s.MatchArgs = []ArgFilter{af(0, OpEqual, "/nope")}
				return s
			}()),
			"[probe]",
		},
		{
			"another selector posts the call",
			mk(func() *Selector {
				s := nsSel(OpIn, "Uts")
				s.MatchArgs = []ArgFilter{af(0, OpEqual, "/nope")}
				return s
			}(), &Selector{}),
			"[]",
		},
		{
			"a later selector sees the change and an earlier one posts",
			mk(&Selector{}, nsSel(OpIn, "Uts")),
			"[]",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := NewSession()
			postedHooks(t, c.ev, s, resetEvent("fx", 9))

			if got := postedHooks(t, c.ev, s, resetEvent("fprobe", 9)); got != c.want {
				t.Errorf("the probe after the call posted %s, want %s", got, c.want)
			}
		})
	}
}

func TestSessionReturnProbeKeepsBaseline(t *testing.T) {
	ret := kprobe("fr", nil, nsSel(OpIn, "Uts"))
	ret.Return = true

	ev := newEval(t, hookMsg(ret, "R"), hookMsg(kprobe("fprobe", nil, nsSel(OpIn, "Uts")), "probe"))
	s := NewSession()

	e := resetEvent("fr", 9)
	e.Return = &Value{Kind: ValueInt}
	postedHooks(t, ev, s, e)

	if got := postedHooks(t, ev, s, resetEvent("fprobe", 9)); got != "[probe]" {
		t.Errorf("posted %s", got)
	}
}

func TestSessionCapabilityBaseline(t *testing.T) {
	ev := newEval(t,
		hookMsg(kprobe("fa", nil, capSel("Effective", "CAP_SYS_ADMIN")), "A"),
		hookMsg(kprobe("fb", nil, capSel("Permitted", "CAP_SYS_ADMIN")), "B"),
		hookMsg(kprobe("fk", nil, capSel("Effective", "CAP_KILL")), "K"),
	)

	t.Run("the whole capability state is taken", func(t *testing.T) {
		s := NewSession()

		for _, c := range []struct{ fn, want string }{
			{"fa", "[A]"}, {"fa", "[]"}, {"fb", "[]"},
		} {
			if got := postedHooks(t, ev, s, resetEvent(c.fn, 1, "CAP_KILL")); got != c.want {
				t.Errorf("%s: posted %s, want %s", c.fn, got, c.want)
			}
		}
	})

	t.Run("a later loss is reported against the new baseline", func(t *testing.T) {
		s := NewSession()
		postedHooks(t, ev, s, resetEvent("fa", 1, "CAP_KILL"))

		if got := postedHooks(t, ev, s, resetEvent("fk", 1)); got != "[K]" {
			t.Errorf("posted %s", got)
		}
	})

	t.Run("namespaces and capabilities are separate baselines", func(t *testing.T) {
		both := newEval(t,
			hookMsg(kprobe("fa", nil, capSel("Effective", "CAP_SYS_ADMIN")), "caps"),
			hookMsg(kprobe("fn", nil, nsSel(OpIn, "Uts")), "ns"),
		)
		s := NewSession()
		postedHooks(t, both, s, resetEvent("fa", 9, "CAP_KILL"))

		if got := postedHooks(t, both, s, resetEvent("fn", 9, "CAP_KILL")); got != "[ns]" {
			t.Errorf("posted %s", got)
		}
	})
}

func TestSessionSharedBetweenPolicies(t *testing.T) {
	a := newEval(t, hookMsg(kprobe("fa", nil, nsSel(OpIn, "Uts")), "A"))
	b := newEval(t, hookMsg(kprobe("fb", nil, nsSel(OpIn, "Uts")), "B"))
	s := NewSession()

	postedHooks(t, a, s, resetEvent("fa", 9))

	if got := postedHooks(t, b, s, resetEvent("fb", 9)); got != "[]" {
		t.Errorf("the second policy posted %s", got)
	}
}

// TestSessionBaselineInDoubt checks when a baseline is in doubt, and for how
// long. The first hook posts by its first selector; only its second one, which
// does not get its turn, has a changes filter, behind a filter that cannot be
// evaluated.
func TestSessionBaselineInDoubt(t *testing.T) {
	changes := []ChangesFilter{{Operator: OpIn, Values: []string{"Uts"}}}

	ev, err := NewEvaluator(policyOf("p",
		kprobe("a", nil, &Selector{}, &Selector{Unsupported: []string{"matchWorkloads"}, MatchNamespaceChanges: changes}),
		kprobe("b", nil, &Selector{MatchNamespaceChanges: changes}),
		kprobe("c", nil, &Selector{Unsupported: []string{"matchWorkloads"}}),
	))
	if err != nil {
		t.Fatal(err)
	}

	call := func(fn string, exec, now uint32) *Event {
		e := kev(fn)
		e.Process.ExecNamespaces = map[string]Namespace{"uts": {Inum: exec}}
		e.Process.Namespaces = map[string]Namespace{"uts": {Inum: now}}

		return e
	}

	eval := func(s *Session, e *Event) *Verdict {
		t.Helper()

		v, err := ev.EvaluateIn(s, e)
		if err != nil {
			t.Fatal(err)
		}

		return v
	}

	s := NewSession()
	if v := eval(s, call("a", 1, 2)); !v.Posted || len(v.Unknown) > 0 {
		t.Errorf("a: posted %v unknown %q", v.Posted, v.Unknown)
	}

	if v := eval(s, call("b", 1, 2)); len(v.Unknown) != 1 || !strings.Contains(v.Unknown[0], "an earlier a call") {
		t.Errorf("b after a: posted %v unknown %q", v.Posted, v.Unknown)
	}

	// Another exec has a baseline of its own.
	if v := eval(s, call("b", 3, 4)); !v.Posted || len(v.Unknown) > 0 {
		t.Errorf("b after an exec: posted %v unknown %q", v.Posted, v.Unknown)
	}

	// A call without a change has nothing to record.
	s = NewSession()
	eval(s, call("a", 1, 1))

	if v := eval(s, call("b", 1, 2)); !v.Posted || len(v.Unknown) > 0 {
		t.Errorf("b after a without a change: posted %v unknown %q", v.Posted, v.Unknown)
	}

	// Nor has an unknown verdict of a hook without a changes filter.
	s = NewSession()
	if v := eval(s, call("c", 1, 2)); len(v.Unknown) == 0 {
		t.Error("c is known")
	}

	if v := eval(s, call("b", 1, 2)); !v.Posted || len(v.Unknown) > 0 {
		t.Errorf("b after c: posted %v unknown %q", v.Posted, v.Unknown)
	}
}

// A call that posts by its second selector, and has no current namespaces for
// the changes filter of the first, leaves the baseline in doubt. One that the
// first selector rejects before that filter does not.
func TestSessionMissingData(t *testing.T) {
	changes := []ChangesFilter{{Operator: OpIn, Values: []string{"Uts"}}}

	for _, tt := range []struct {
		name   string
		binary string
		doubt  bool
	}{
		{"the changes filter runs", neutralBinary, true},
		{"an earlier filter rejects", "/other", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ev := newEval(t,
				kprobe("a", []Arg{arg(0, "int")}, &Selector{
					MatchBinaries:         []BinaryFilter{{Operator: OpIn, Values: []string{tt.binary}}},
					MatchNamespaceChanges: changes,
					MatchArgs:             []ArgFilter{af(0, OpEqual, "2")},
				}, &Selector{}),
				kprobe("b", nil, &Selector{MatchNamespaceChanges: changes}),
			)

			first, second := kev("a", vInt(1)), kev("b")
			for _, e := range []*Event{first, second} {
				e.Process.Binary = neutralBinary
				e.Process.ExecNamespaces = map[string]Namespace{"uts": {Inum: 1}}
			}

			second.Process.Namespaces = map[string]Namespace{"uts": {Inum: 2}}

			s := NewSession()
			if v, err := ev.EvaluateIn(s, first); err != nil || !v.Posted || len(v.Unknown) > 0 {
				t.Fatalf("a: %v %+v", err, v)
			}

			v, err := ev.EvaluateIn(s, second)
			if err != nil {
				t.Fatal(err)
			}

			if isUnknown(v, "an earlier a call") != tt.doubt || v.Posted == tt.doubt {
				t.Errorf("b: posted %v unknown %q, want doubt %v", v.Posted, v.Unknown, tt.doubt)
			}
		})
	}
}
