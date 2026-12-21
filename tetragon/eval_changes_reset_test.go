package tetragon

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestOracleChangesReset replays the calls of the reset cases (see the
// README of testdata/oracle): each step is one process that changes its
// namespaces or capabilities once and then makes several hooked calls. The
// events the agent posted are in the export, so the calls it did not post
// are the ones to check, and they can only be checked by evaluating the
// calls of a step in order, as one Session. Without the session the
// evaluator compares every call with the baseline of the exec and posts
// the calls the agent left out.
func TestOracleChangesReset(t *testing.T) {
	dirs, err := filepath.Glob("testdata/oracle*/v*/match*changes-reset")
	if err != nil || len(dirs) < 4 {
		t.Fatalf("cases: %v %v", dirs, err)
	}

	for _, dir := range dirs {
		rel := Release(filepath.Base(filepath.Dir(dir)))
		name := filepath.Base(filepath.Dir(filepath.Dir(dir))) + "/" + string(rel) + "/" + filepath.Base(dir)

		t.Run(name, func(t *testing.T) {
			steps := replaySteps(t, dir, rel)
			if len(steps) < 8 {
				t.Fatalf("%d steps", len(steps))
			}

			var excess int

			for _, st := range steps {
				if got := st.replay(NewSession()); !slices.Equal(got, st.agent) {
					t.Errorf("step %s: the agent posted %v, the evaluator in a session %v", st.name, st.agent, got)
				}

				excess += len(st.replay(nil)) - len(st.agent)
			}

			if excess <= 0 {
				t.Error("the evaluator without a session posts no more than the agent: the case does not show the baseline update")
			}
		})
	}
}

// TestUnknownBaseline makes one hook of each reset case undecided and replays
// the calls. What the unsupported filter would have said is not known, so a
// verdict that is given as known has to hold in both worlds: the one where the
// filter always matches, which is the recorded policy, and the one where it never
// does.
func TestUnknownBaseline(t *testing.T) {
	dirs, err := filepath.Glob("testdata/oracle*/v*/match*changes-reset")
	if err != nil || len(dirs) < 4 {
		t.Fatalf("cases: %v %v", dirs, err)
	}

	var known, unknown, carried int

	for _, dir := range dirs {
		rel := Release(filepath.Base(filepath.Dir(dir)))

		for _, unsupported := range []string{"matchCEL", "macros"} {
			for h := range replaySteps(t, dir, rel)[0].ev.policy.Spec.KProbes {
				// Each world has a policy of its own to change.
				always, never, open := replaySteps(t, dir, rel), replaySteps(t, dir, rel), replaySteps(t, dir, rel)

				for i := range open {
					recompile(t, &never[i], func(p *Policy) {
						for _, s := range p.Spec.KProbes[h].Selectors {
							s.MatchPIDs = []PIDFilter{{Operator: OpIn, Values: []uint32{4194303}}}
						}
					})
					recompile(t, &open[i], func(p *Policy) {
						for _, s := range p.Spec.KProbes[h].Selectors {
							s.Unsupported = []string{unsupported}
						}
					})

					sa, sn, so := NewSession(), NewSession(), NewSession()

					for j := range open[i].calls {
						va, vn, vo := all(t, always[i], sa, j), all(t, never[i], sn, j), all(t, open[i], so, j)

						for k, v := range vo {
							if len(v.Unknown) > 0 {
								unknown++

								if strings.Contains(v.Unknown[0], "an earlier") {
									carried++
								}

								continue
							}

							known++

							if v.Posted != va[k].Posted || v.Posted != vn[k].Posted {
								t.Errorf("%s, hook %d %s, step %s call %d: hook %s is given as posted %v, but it is %v or %v", dir, h, unsupported, open[i].name, j, hookPath(v.Hook), v.Posted, va[k].Posted, vn[k].Posted)
							}
						}
					}
				}
			}
		}
	}

	t.Logf("%d known, %d unknown, %d of them for the baseline", known, unknown, carried)

	if known == 0 || carried == 0 {
		t.Error("the cases do not show both a known verdict and a baseline in doubt")
	}
}

func all(t *testing.T, st replayStep, s *Session, call int) []*Verdict {
	t.Helper()

	vs, err := st.ev.EvaluateAllIn(s, st.calls[call])
	if err != nil {
		t.Fatal(err)
	}

	return vs
}

// recompile changes the policy of a step and makes an evaluator for it.
func recompile(t *testing.T, st *replayStep, change func(*Policy)) {
	t.Helper()

	change(st.ev.policy)

	ev, err := NewEvaluator(st.ev.policy)
	if err != nil {
		t.Fatal(err)
	}

	st.ev = ev
}

// replayStep is one step of a reset case.
type replayStep struct {
	name  string
	ev    *Evaluator
	calls []*Event

	// agent are the messages of the events the agent posted, in order.
	agent []string
}

// replay evaluates the calls in order and returns the messages of the hooks
// that post. A nil session evaluates every call on its own.
func (st replayStep) replay(s *Session) []string {
	var posted []string

	for _, c := range st.calls {
		vs, err := st.ev.EvaluateAllIn(s, c)
		if err != nil {
			panic(err)
		}

		for _, v := range vs {
			if v.Hook != nil && v.Posted {
				posted = append(posted, v.Hook.Message)
			}
		}
	}

	return posted
}

func replaySteps(t *testing.T, dir string, rel Release) []replayStep {
	t.Helper()

	ps, err := ParseFile(filepath.Join(dir, "policy.yaml"), ParseOptions{Release: rel})
	if err != nil {
		t.Fatal(err)
	}

	ev, err := NewEvaluator(ps[0])
	if err != nil {
		t.Fatal(err)
	}

	set := readOracleExport(t, dir)

	b, err := os.ReadFile(filepath.Join(dir, "outcomes.json"))
	if err != nil {
		t.Fatal(err)
	}

	var out struct {
		Steps []struct {
			Name   string   `json:"name"`
			Argv   []string `json:"argv"`
			PID    uint32   `json:"pid"`
			Result *struct {
				State json.RawMessage `json:"state"`
			} `json:"result"`
		} `json:"steps"`
	}

	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}

	var steps []replayStep

	for _, s := range out.Steps {
		st := replayStep{name: s.Name, ev: ev}

		var proc *Process

		for _, p := range set.Processes {
			if p.PID == s.PID && p.ExecNamespaces != nil && (proc == nil || p.ExecID < proc.ExecID) {
				proc = p
			}
		}

		if proc == nil {
			t.Fatalf("step %s: no exec event of pid %d", s.Name, s.PID)
		}

		for _, e := range set.Events {
			if e.Process.PID == s.PID {
				st.agent = append(st.agent, e.Observed.Message)
			}
		}

		// The command line is [unshare X | capset-drop X] seq cmd [-- cmd]...
		argv := s.Argv[1:]
		if i := slices.Index(argv, "seq"); i >= 0 {
			argv = argv[i+1:]
		}

		for i, c := range strings.Split(strings.Join(argv, "\x00"), "\x00--\x00") {
			e := replayCall(t, strings.Split(c, "\x00"))
			e.Process = *proc
			e.Time = time.Unix(1_700_000_000+int64(i), 0).UTC()

			if s.Result != nil && s.Result.State != nil {
				var w wireCurrent
				if err := json.Unmarshal(s.Result.State, &w); err != nil {
					t.Fatal(err)
				}

				if err := applyCurrent(e, &w); err != nil {
					t.Fatal(err)
				}
			}

			st.calls = append(st.calls, e)
		}

		steps = append(steps, st)
	}

	return steps
}

// replayCall builds the kprobe event of one helper command of the reset
// cases.
func replayCall(t *testing.T, c []string) *Event {
	t.Helper()

	num := func(s string) Value {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			t.Fatal(err)
		}

		return vInt(n)
	}

	e := &Event{Kind: EventKprobe}

	switch c[0] {
	case "symlink":
		e.Function, e.Args = "sys_symlinkat", []Value{vStr(c[1])}
	case "dup":
		e.Function, e.Args = "sys_dup", []Value{num(c[1])}
	case "setuid":
		e.Function, e.Args = "sys_setuid", []Value{num(c[1])}
	case "link":
		e.Function, e.Args = "sys_linkat", []Value{vInt(-100), vStr(c[1])}
	case "mount":
		e.Function, e.Args = "sys_mount", []Value{vStr(c[1])}
	case "clock-settime":
		e.Function, e.Args = "sys_clock_settime", []Value{vInt(0)}
	default:
		t.Fatalf("no kernel function for the helper command %q", c[0])
	}

	return e
}

// The sample events of the reset tests: one process that lost its own UTS
// namespace and its CAP_SYS_ADMIN since the exec.
func resetEvent(fn string, uts uint32, caps ...string) *Event {
	ev := kev(fn, vStr("/tmp/x"))
	ev.Process.ExecNamespaces = nsMap(map[string]uint32{"uts": 1, "net": 2})
	ev.Process.Namespaces = nsMap(map[string]uint32{"uts": uts, "net": 2})
	ev.Process.ExecCaps = &Capabilities{Effective: []string{"CAP_KILL", "CAP_SYS_ADMIN"}, Permitted: []string{"CAP_KILL", "CAP_SYS_ADMIN"}}
	ev.Process.Caps = Capabilities{Effective: caps, Permitted: caps}

	return ev
}

func postedHooks(t *testing.T, ev *Evaluator, s *Session, e *Event) string {
	t.Helper()

	vs, err := ev.EvaluateAllIn(s, e)
	if err != nil {
		t.Fatal(err)
	}

	var got []string

	for _, v := range vs {
		if v.Posted {
			got = append(got, v.Hook.Message)
		}
	}

	return fmt.Sprint(got)
}
