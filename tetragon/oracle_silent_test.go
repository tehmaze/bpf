package tetragon

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// TestOracleCorpus (oracle_test.go) checks that every event the agent posted
// is reproduced. This test checks the other direction: for every call a
// helper step made, the evaluator posts exactly what the agent posted. The
// calls come from a table of what each helper subcommand reaches in the
// kernel (oracle_synth_test.go); the agent's export says which of them it
// posted. A call the agent did not post must not be posted by the evaluator,
// a call it posted must be, with the same action, and a step the agent
// killed or whose call it made fail must be killed or overridden by a
// verdict.

// silentKnown lists cases where the evaluator differs from the agent in what
// it posts, with why. They are checked to still differ, so a fix shows up.
var silentKnown = map[string]string{
	"v1.7.1/usdt-two-string-filters":              "the later string filter replaced the earlier one; the verdict is unknown",
	"el9/v1.7.0/list-syscalls-tracepoint-adapted": el9SyscallIndex,
	"el9/v1.7.0/syscall-abi-bare-names":           el9SyscallIndex,
	"el9/v1.7.0/syscall-abi-explicit":             el9SyscallIndex,
	"el9/v1.7.0/syscall-i386-equal":               el9SyscallIndex,
	"el9/v1.7.0/syscall-i386-greater":             el9SyscallIndex,
	"el9/v1.7.0/syscall-i386-inmap":               el9SyscallIndex,
}

// silentTally counts the (step, hook, call) triples of a case.
type silentTally struct {
	// silent triples are checked not to post, posted ones to post with the
	// agent's action.
	silent, posted int

	// noise counts how many of them are calls of the Go runtime.
	noise int

	// skipped triples have a hook the table cannot make an event for.
	skipped int

	// unreached (step, hook) pairs have no call that reaches the hook.
	unreached int

	// afterKill counts calls not reached because an earlier one killed the
	// process.
	afterKill int

	// unexplained agent events have no synthesized counterpart.
	unexplained int
}

func (t silentTally) String() string {
	return fmt.Sprintf("silent=%d posted=%d (runtime-noise triples %d) skipped=%d unreached-hooks=%d after-kill-calls=%d unexplained-agent-events=%d",
		t.silent, t.posted, t.noise, t.skipped, t.unreached, t.afterKill, t.unexplained)
}

func TestOracleSilence(t *testing.T) {
	cases, err := filepath.Glob("testdata/oracle/v*/*/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}

	if len(cases) == 0 {
		t.Fatal("no oracle cases")
	}

	el9, err := filepath.Glob("testdata/oracle-el9/v*/*/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}

	if len(el9) == 0 {
		t.Fatal("no EL9 oracle cases")
	}

	arm, err := filepath.Glob("testdata/oracle-arm64/v*/*/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}

	if len(arm) == 0 {
		t.Fatal("no arm64 oracle cases")
	}

	cases = append(cases, el9...)
	cases = append(cases, arm...)

	var total silentTally

	for _, pf := range cases {
		dir := filepath.Dir(pf)
		rel := Release(filepath.Base(filepath.Dir(dir)))
		name := string(rel) + "/" + filepath.Base(dir)

		if strings.Contains(pf, "oracle-el9") {
			name = "el9/" + name
		}

		if strings.Contains(pf, "oracle-arm64") {
			name = "arm64/" + name
		}

		t.Run(name, func(t *testing.T) {
			diffs, tl, skips := silentCase(t, dir, rel)

			t.Logf("%s", tl)

			for _, s := range skips {
				t.Logf("skipped: %s", s)
			}

			total.silent += tl.silent
			total.posted += tl.posted
			total.noise += tl.noise
			total.skipped += tl.skipped
			total.unreached += tl.unreached
			total.afterKill += tl.afterKill
			total.unexplained += tl.unexplained

			why, known := silentKnown[name]

			switch {
			case known && len(diffs) == 0:
				t.Errorf("listed as a known difference (%s), but the evaluator now agrees with the agent", why)
			case !known:
				for _, d := range diffs {
					t.Error(d)
				}
			}
		})
	}

	t.Logf("all cases: %s", total)
}

// agentGroup is what the agent posted for one key.
type agentGroup struct {
	actions []string
}

// silentCase returns how the evaluator disagrees with the agent on one case.
func silentCase(t *testing.T, dir string, rel Release) (diffs []string, tl silentTally, skips []string) {
	t.Helper()

	if _, err := os.Stat(filepath.Join(dir, "refusal.txt")); err == nil {
		return nil, tl, []string{"the agent refused the policy: nothing ran"}
	}

	ps, err := ParseFile(filepath.Join(dir, "policy.yaml"), ParseOptions{Release: rel})
	if err != nil {
		t.Fatal(err)
	}

	ev, err := NewEvaluatorOptions(ps[0], EvalOptions{NoKprobeMulti: noKprobeMulti(t, dir)})
	if err != nil {
		t.Fatal(err)
	}

	set := readOracleExport(t, dir)

	steps, err := loadSynthSteps(dir, set)
	if err != nil {
		t.Fatal(err)
	}

	hooks := ps[0].Hooks()
	skipCount := map[string]int{}

	// The errnos an Override of the policy can return.
	overrideErrnos := map[int32]bool{}

	for _, h := range hooks {
		for _, s := range h.Selectors {
			for _, a := range s.MatchActions {
				if a.Name == ActionOverride {
					overrideErrnos[abs32(a.ArgError)] = true
				}
			}
		}
	}

	for _, st := range steps {
		d, stl := silentStep(ev, hooks, set, ps[0].Name, st, skipCount, overrideErrnos)
		diffs = append(diffs, d...)
		tl.silent += stl.silent
		tl.posted += stl.posted
		tl.noise += stl.noise
		tl.skipped += stl.skipped
		tl.unreached += stl.unreached
		tl.afterKill += stl.afterKill
		tl.unexplained += stl.unexplained

		for _, n := range st.notes {
			skipCount["table: "+n]++
		}
	}

	for k, n := range skipCount {
		skips = append(skips, fmt.Sprintf("%s (x%d)", k, n))
	}

	sort.Strings(skips)

	return diffs, tl, skips
}

func abs32(n int32) int32 {
	if n < 0 {
		return -n
	}

	return n
}

// triple is one (hook, call) pair of a step with the evaluator's verdict.
type triple struct {
	hook  *Hook
	call  *synthCall
	event *Event
	v     *Verdict
	key   string
}

func (tr triple) posted() bool { return tr.v.Posted }

func (tr triple) action() string {
	if tr.v.Action == "" {
		return string(ActionPost)
	}

	return string(tr.v.Action)
}

func silentExplain(v *Verdict) string {
	var sb strings.Builder
	if err := v.Explain(&sb); err != nil {
		return err.Error()
	}

	return strings.TrimSpace(sb.String())
}

var deadlySignals = map[string]uint32{"SIGKILL": 9, "SIGTERM": 15}

// silentStep checks one step.
func silentStep(ev *Evaluator, hooks []*Hook, set *EventSet, policy string, st *synthStep, skipCount map[string]int, overrideErrnos map[int32]bool) (diffs []string, tl silentTally) {
	var triples []triple

	reached := map[*Hook]bool{}
	killedBy := map[uint32]bool{}
	cut := false

	type override struct {
		call  *synthCall
		errno int32
		v     *Verdict
	}

	var overrides []override

	overridden := map[*synthCall]bool{}

	for _, ph := range st.phases {
		for _, c := range ph.calls {
			if cut {
				tl.afterKill++

				continue
			}

			dying := false

		events:
			for _, e := range c.evs {
				for _, h := range hooks {
					if !hookMatches(h, e) {
						continue
					}

					reached[h] = true

					event, why := synthEvent(h, e, ph, c)
					if why != "" {
						tl.skipped++
						skipCount[fmt.Sprintf("hook %d (%s): %s", h.Index, hookLabel(h), why)]++

						continue
					}

					vs, err := ev.EvaluateAll(event)
					if err != nil {
						diffs = append(diffs, fmt.Sprintf("%s: %v", st.name, err))

						continue
					}

					var v *Verdict

					for _, x := range vs {
						if x.Hook != nil && x.Hook.Kind == h.Kind && x.Hook.Index == h.Index {
							v = x
						}
					}

					if v == nil {
						diffs = append(diffs, fmt.Sprintf("%s: %s: the evaluator has no verdict for hook %d, which the event is made for", st.name, eventWhat(event), h.Index))

						continue
					}

					tr := triple{hook: h, call: c, event: event, v: v, key: eventKey(event, h.Message)}
					triples = append(triples, tr)

					if c.noise {
						tl.noise++
					}

					if v.Killed || v.Signal == 9 {
						killedBy[9] = true
						dying = true
					} else if v.Signal == 15 {
						killedBy[15] = true
						dying = true
					} else if v.Signal != 0 && !v.Monitor {
						killedBy[v.Signal] = true
					}

					if v.Override && !v.Monitor {
						overrides = append(overrides, override{c, abs32(v.Errno), v})
						overridden[c] = true

						// The call returns the error; nothing deeper in it runs.
						break events
					}
				}
			}

			if dying {
				cut = true
			}
		}
	}

	for _, h := range hooks {
		if !reached[h] {
			tl.unreached++
		}
	}

	// Count what the agent posted for this pid.
	agent := map[string]*agentGroup{}

	for _, e := range set.Events {
		if e.Observed == nil || e.Observed.PolicyName != policy || e.Process.PID != st.pid {
			continue
		}

		e = ownArgs(e, hooks)

		g := agent[eventKey(e, e.Observed.Message)]
		if g == nil {
			g = &agentGroup{}
			agent[eventKey(e, e.Observed.Message)] = g
		}

		a, ok := ExportAction(e.Observed.Action)
		if !ok {
			a = ActionPost
		}

		g.actions = append(g.actions, string(a))
	}

	byKey := map[string][]triple{}

	for _, tr := range triples {
		byKey[tr.key] = append(byKey[tr.key], tr)
	}

	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}

	sort.Strings(keys)

	for _, k := range keys {
		trs := byKey[k]

		var evalActs []string

		for _, tr := range trs {
			if tr.posted() {
				evalActs = append(evalActs, tr.action())
			}
		}

		var agentActs []string
		if g := agent[k]; g != nil {
			agentActs = append(agentActs, g.actions...)
		}

		sort.Strings(evalActs)
		sort.Strings(agentActs)

		if strings.Join(evalActs, ",") == strings.Join(agentActs, ",") {
			for _, tr := range trs {
				if tr.posted() {
					tl.posted++
				} else {
					tl.silent++
				}
			}

			continue
		}

		var sb strings.Builder

		fmt.Fprintf(&sb, "step %s: %s\n  agent posted %v, evaluator posted %v", st.name, strings.ReplaceAll(k, "|", " | "), agentActs, evalActs)

		if len(agentActs) == 0 {
			sb.WriteString(" (the agent was silent here)")
		}

		shown := 0

		for _, tr := range trs {
			// Show the verdicts that are on the wrong side.
			wrong := (len(agentActs) == 0 && tr.posted()) || (len(agentActs) > 0 && !tr.posted())
			if wrong && shown < 2 {
				shown++

				fmt.Fprintf(&sb, "\n  hook %d (%s):\n    %s", tr.hook.Index, hookLabel(tr.hook), strings.ReplaceAll(silentExplain(tr.v), "\n", "\n    "))
			}
		}

		diffs = append(diffs, sb.String())
	}

	for k, g := range agent {
		if _, ok := byKey[k]; !ok {
			tl.unexplained += len(g.actions)
		}
	}

	// Enforcement.
	for name, sig := range deadlySignals {
		if st.signal == name && !killedBy[sig] {
			diffs = append(diffs, fmt.Sprintf("step %s: the process was ended by %s, but no verdict sends it", st.name, name))
		}

		if killedBy[sig] && st.signal != name {
			diffs = append(diffs, fmt.Sprintf("step %s: a verdict sends signal %d, but the process ended with %q", st.name, sig, st.signal))
		}
	}

	for _, o := range overrides {
		// A uprobe changes registers, not the errno of a system call:
		// TestOracleUprobeRegisters checks those.
		if !o.call.known || o.v.Hook.Kind == HookUprobe {
			continue
		}

		if int32(o.call.errno) != o.errno { //nolint:gosec // errno.
			diffs = append(diffs, fmt.Sprintf("step %s: Override of %s returns %d, the helper saw errno %d:\n  %s",
				st.name, o.call.name, o.errno, o.call.errno, silentExplain(o.v)))
		}
	}

	for _, ph := range st.phases {
		for _, c := range ph.calls {
			if c.noise || !c.known || c.errno == 0 || overridden[c] {
				continue
			}

			if overrideErrnos[int32(c.errno)] { //nolint:gosec // errno.
				diffs = append(diffs, fmt.Sprintf("step %s: %s failed with errno %d, which an Override of the policy returns, but no verdict overrides it",
					st.name, c.name, c.errno))
			}
		}
	}

	return diffs, tl
}

// ownArgs returns the event with the arguments of its hook only. For a USDT probe
// at several places, v1.7.1 lists the arguments of the places before it too, with
// the value 0.
func ownArgs(e *Event, hooks []*Hook) *Event {
	if e.Kind != EventUSDT {
		return e
	}

	for _, h := range hooks {
		if h.Kind == HookUSDT && h.Path == e.Path && h.Provider == e.Provider && h.Probe == e.Probe && h.Message == e.Observed.Message {
			own := *e
			own.Args = e.Args[:min(len(e.Args), len(h.Args))]

			return &own
		}
	}

	return e
}

func hookLabel(h *Hook) string {
	if h.Kind == HookTracepoint {
		return h.Subsystem + "/" + h.Event
	}

	if h.Kind == HookUSDT {
		return h.Provider + ":" + h.Probe
	}

	return h.Call
}
