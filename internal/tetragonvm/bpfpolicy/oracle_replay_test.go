package bpfpolicy

import (
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/internal/tetragonvm/scenario"
	"github.com/tehmaze/bpf/tracingpolicy"
)

// oracleReplay runs a case whose steps are one process each that changes its
// namespaces or capabilities and then makes several hooked calls. The
// programs keep the baseline of the changes filters in the execve map and
// move it after a call that posts, so a call can only be judged with the
// calls before it. Each step has one session of the evaluator and, on the
// machine, one entry of the process in the execve map that the first call
// fills and the later calls leave alone.
func oracleReplay(t *testing.T, dir string) (agree, posted int) {
	t.Helper()
	pol := parse(t, dir)
	hooks := pol.Hooks()
	machines, multi, _ := policyMachines(t, dir, pol)
	ev, err := tracingpolicy.NewEvaluatorOptions(pol, tracingpolicy.EvalOptions{NoKprobeMulti: !multi})
	if err != nil {
		t.Fatal(err)
	}
	byFn := map[string][]int{}
	for i, h := range hooks {
		byFn[normFn(h.Call)] = append(byFn[normFn(h.Call)], i)
	}

	set := readExport(t, dir)
	b, err := os.ReadFile(filepath.Join(dir, "outcomes.json"))
	if err != nil {
		t.Fatal(err)
	}
	outcomes, err := scenario.ReadOutcomes(b)
	if err != nil {
		t.Fatal(err)
	}

	var steps, reset int
	for _, s := range outcomes.Steps {
		calls, proc := replayCalls(t, set, s)
		steps++
		session := tracingpolicy.NewSession()
		for n, c := range calls {
			idx := byFn[c.fn]
			if len(idx) != 1 {
				t.Fatalf("step %s: %d hooks on %s, the replay takes one", s.Name, len(idx), c.fn)
			}
			i := idx[0]
			c.proc, c.parent = proc, set.Processes[proc.ParentExecID]
			e, err := eventOf(hooks[i], c)
			if err != nil {
				t.Fatal(err)
			}
			vs, err := ev.EvaluateAllIn(session, e)
			if err != nil {
				t.Fatal(err)
			}
			alone, err := ev.EvaluateAll(e)
			if err != nil {
				t.Fatal(err)
			}
			var want, wantAlone result
			for _, v := range vs {
				if v.Hook != nil && v.Hook.Index == hooks[i].Index {
					want = verdictOf(v)
				}
			}
			for _, v := range alone {
				if v.Hook != nil && v.Hook.Index == hooks[i].Index {
					wantAlone = verdictOf(v)
				}
			}
			if want != wantAlone {
				reset++
			}

			call := callOf(hooks[i], c)
			call.Continue = n > 0
			if multi {
				call.Hook = uint32(i) //nolint:gosec // a small count.
			}
			out, err := machines[i].Run(call)
			if err != nil {
				t.Errorf("step %s call %d (%s): %v", s.Name, n, c.fn, err)
				continue
			}
			if got := outcomeOf(out); got != want {
				t.Errorf("step %s call %d %s%s: programs %s, evaluator %s", s.Name, n, c.fn, fmtArgs(c.args), got, want)
				continue
			}
			agree++
			if want.posted {
				posted++
			}
		}
	}
	if steps < 8 {
		t.Errorf("%d steps", steps)
	}
	if reset == 0 {
		t.Error("the baseline never moves in the case: the evaluator gives the same verdicts without a session")
	}
	t.Logf("%d calls differ from what the evaluator says without the baseline of the earlier calls", reset)
	return agree, posted
}

// readExport reads the export of a case.
func readExport(t *testing.T, dir string) *tracingpolicy.EventSet {
	t.Helper()
	f, err := os.Open(filepath.Join(dir, "export.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	set, err := tracingpolicy.ReadExport(f, "export.json")
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// replayCalls returns the calls of a step in order, from the helper command
// line "[unshare TYPES | capset-drop CAPS] seq CALL [-- CALL]...", and the
// process that makes them: the exec of the helper with the state the helper
// reported after it changed its namespaces or capabilities.
func replayCalls(t *testing.T, set *tracingpolicy.EventSet, s scenario.StepOutcome) ([]scenarioCall, tracingpolicy.Process) {
	t.Helper()
	argv := s.Argv[1:]
	i := slices.Index(argv, "seq")
	if i < 0 {
		t.Fatalf("step %s: no seq in %v", s.Name, s.Argv)
	}
	var calls []scenarioCall
	for _, seg := range strings.Split(strings.Join(argv[i+1:], "\x00"), "\x00--\x00") {
		cs := stepCalls(strings.Split(seg, "\x00"), 0)
		if len(cs) != 1 {
			t.Fatalf("step %s: %q makes %d calls", s.Name, seg, len(cs))
		}
		cs[0].where = "step " + s.Name
		calls = append(calls, cs[0])
	}

	// The driver forks before it execs the helper: the exec of the helper
	// is the first process of its PID that has a baseline.
	var proc *tracingpolicy.Process
	for _, id := range slices.Sorted(maps.Keys(set.Processes)) {
		p := set.Processes[id]
		if int(p.PID) == s.PID && path.Base(p.Binary) == "tvw" && p.ExecNamespaces != nil {
			proc = p
			break
		}
	}
	if proc == nil {
		t.Fatalf("step %s: no exec of pid %d", s.Name, s.PID)
	}
	p := *proc
	p.StateAtExec = false
	if s.Result != nil && s.Result.State != nil {
		applyState(t, &p, s.Result.State)
	}
	return calls, p
}

// applyState gives p the namespaces and capabilities that the helper saw.
func applyState(t *testing.T, p *tracingpolicy.Process, st *scenario.ThreadState) {
	t.Helper()
	ns := maps.Clone(p.Namespaces)
	if ns == nil {
		ns = map[string]tracingpolicy.Namespace{}
	}
	for name, n := range st.NS {
		ns[name] = tracingpolicy.Namespace{Inum: uint32(n.Inum), IsHost: n.IsHost} //nolint:gosec // an inode number of 32 bits.
	}
	p.Namespaces = ns

	var c tracingpolicy.Capabilities
	for _, f := range []struct {
		in  string
		dst *[]string
	}{{st.CapMasks.Permitted, &c.Permitted}, {st.CapMasks.Effective, &c.Effective}, {st.CapMasks.Inheritable, &c.Inheritable}} {
		mask, err := strconv.ParseUint(strings.TrimPrefix(f.in, "0x"), 16, 64)
		if err != nil {
			t.Fatalf("capability mask %q: %v", f.in, err)
		}
		for n, name := range capabilityNames {
			if mask&(1<<n) != 0 {
				*f.dst = append(*f.dst, name)
			}
		}
	}
	p.Caps, p.CapsKnown = c, true
}
