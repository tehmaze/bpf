package bpfpolicy

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/tehmaze/bpf/tracingpolicy"
)

// overlapCall is a call of the thread tid to sys_read.
func overlapCall(tid uint32, ret int64, args ...rawArg) scenarioCall {
	c := syntheticCall("sys_read", ret, args...)
	c.proc.PID, c.proc.TID = tid, tid
	return c
}

// overlapOrders are the orders in which two calls, A and B, enter and
// return: the second to enter returns last, or first.
var overlapOrders = []struct {
	name  string
	steps []string
}{
	{"A-B-A-B", []string{"enter A", "enter B", "leave A", "leave B"}},
	{"A-B-B-A", []string{"enter A", "enter B", "leave B", "leave A"}},
}

// runOverlap runs the calls a and b of the hook in the machine in the order
// given, A on CPU 0 and B on cpuB, and returns the merged outcome of each.
func runOverlap(t *testing.T, m *Machine, h *tracingpolicy.Hook, steps []string, a, b scenarioCall, cpuB uint32) (outA, outB *Outcome) {
	t.Helper()
	calls := map[string]Call{"A": callOf(h, a), "B": callOf(h, b)}
	calls["B"] = withCPU(calls["B"], cpuB)
	outs := map[string]*Outcome{}
	for _, s := range steps {
		var op, who string
		if _, err := fmt.Sscanf(s, "%s %s", &op, &who); err != nil {
			t.Fatal(err)
		}
		var err error
		switch op {
		case "enter":
			outs[who], err = m.Enter(calls[who])
		case "leave":
			outs[who], err = m.Leave(calls[who], outs[who])
		}
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	return outs["A"], outs["B"]
}

// TestOverlappingReturns checks that two threads that are inside the hooked
// function at the same time each get their own return event: the entry
// programs keep what the return programs need in maps that both objects
// share, keyed by the thread.
func TestOverlappingReturns(t *testing.T) {
	t.Run("copy", func(t *testing.T) {
		pol := syntheticPolicy(t, returnCopyPolicy)
		h := pol.Hooks()[0]
		ev, err := tracingpolicy.NewEvaluator(pol)
		if err != nil {
			t.Fatal(err)
		}
		dataA, dataB := "alpha-alpha-alpha", "bravo!"
		for _, o := range overlapOrders {
			t.Run(o.name, func(t *testing.T) {
				machines, _ := loadMachines(t, pol, false)
				a := overlapCall(70, 5, num(3), str(dataA), num(int64(len(dataA))))
				b := overlapCall(71, 4, num(4), str(dataB), num(int64(len(dataB))))
				outA, outB := runOverlap(t, machines[0], h, o.steps, a, b, 1)
				for _, x := range []struct {
					name string
					c    scenarioCall
					out  *Outcome
					data string
				}{{"A", a, outA, dataA}, {"B", b, outB, dataB}} {
					want, got := verdictFor(t, ev, h, x.c), outcomeOf(x.out)
					if want != got {
						t.Errorf("%s: programs %s, evaluator %s", x.name, got, want)
					}
					if !got.posted {
						t.Fatalf("%s: not posted", x.name)
					}
					// The buffer is the one of this thread, cut at its
					// return value.
					n := int(x.c.ret) //nolint:gosec // small.
					var found bool
					for _, e := range x.out.Events {
						if bytes.Contains(e, []byte(x.data[:n])) && (n == len(x.data) || !bytes.Contains(e, []byte(x.data[:n+1]))) {
							found = true
						}
					}
					if !found {
						t.Errorf("%s: no event holds exactly %q", x.name, x.data[:n])
					}
				}
			})
		}
	})

	t.Run("actions", func(t *testing.T) {
		pol := syntheticPolicy(t, returnActionPolicy)
		h := pol.Hooks()[0]
		ev, err := tracingpolicy.NewEvaluator(pol)
		if err != nil {
			t.Fatal(err)
		}
		// A read that fails kills its process, one that returns data is
		// not posted; the two threads differ in that.
		for _, o := range overlapOrders {
			for _, rets := range [][2]int64{{-1, 100}, {100, -1}, {-9, 0}, {-1, -1}, {100, 100}} {
				t.Run(fmt.Sprintf("%s/%d,%d", o.name, rets[0], rets[1]), func(t *testing.T) {
					machines, _ := loadMachines(t, pol, false)
					a := overlapCall(70, rets[0], num(3))
					b := overlapCall(71, rets[1], num(4))
					outA, outB := runOverlap(t, machines[0], h, o.steps, a, b, 1)
					for _, x := range []struct {
						name string
						c    scenarioCall
						out  *Outcome
					}{{"A", a, outA}, {"B", b, outB}} {
						if want, got := verdictFor(t, ev, h, x.c), outcomeOf(x.out); want != got {
							t.Errorf("%s: programs %s, evaluator %s", x.name, got, want)
						}
					}
				})
			}
		}
	})
}

// TestNestedReturns records what happens when one thread enters the hooked
// function again before the first call returns, as a recursive function or a
// probe in a signal handler does. The sensor keeps what the entry stores for
// the return in a map keyed by the thread, so the inner call replaces the
// entry of the outer one and the first return consumes it: the outer call
// finds nothing and is dropped. The evaluator has no notion of that, so the
// test checks the programs only.
func TestNestedReturns(t *testing.T) {
	pol := syntheticPolicy(t, returnCopyPolicy)
	h := pol.Hooks()[0]
	machines, _ := loadMachines(t, pol, false)
	m := machines[0]
	outer := overlapCall(70, 5, num(3), str("outer-data"), num(10))
	inner := overlapCall(70, 5, num(3), str("inner-data"), num(10))
	co, ci := callOf(h, outer), callOf(h, inner)
	oOuter, err := m.Enter(co)
	if err != nil {
		t.Fatal(err)
	}
	oInner, err := m.Enter(ci)
	if err != nil {
		t.Fatal(err)
	}
	if oInner, err = m.Leave(ci, oInner); err != nil {
		t.Fatal(err)
	}
	if oOuter, err = m.Leave(co, oOuter); err != nil {
		t.Fatal(err)
	}
	has := func(o *Outcome, s string) bool {
		for _, e := range o.Events {
			if bytes.Contains(e, []byte(s)) {
				return true
			}
		}
		return false
	}
	// Both calls return five bytes: the buffer shows its first five.
	if !oInner.Posted || !has(oInner, "inner") || has(oInner, "outer") {
		t.Errorf("inner call: posted %v, holds inner %v, outer %v; want its own buffer", oInner.Posted, has(oInner, "inner"), has(oInner, "outer"))
	}
	if oOuter.Posted {
		t.Errorf("outer call: posted, with the buffer of the inner call %v; want dropped, as its entry is gone", has(oOuter, "inner"))
	}
}

// verdictFor is the verdict of the evaluator for call c at hook h.
func verdictFor(t *testing.T, ev *tracingpolicy.Evaluator, h *tracingpolicy.Hook, c scenarioCall) result {
	t.Helper()
	e, err := eventOf(h, c)
	if err != nil {
		t.Fatal(err)
	}
	vs, err := ev.EvaluateAll(e)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vs {
		if v.Hook != nil && v.Hook.Index == h.Index {
			return verdictOf(v)
		}
	}
	return result{}
}

func withCPU(c Call, cpu uint32) Call {
	c.CPU = cpu
	return c
}
