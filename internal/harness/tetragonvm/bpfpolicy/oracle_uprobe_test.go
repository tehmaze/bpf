package bpfpolicy

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/internal/harness/kernelbtf"
	"github.com/tehmaze/bpf/internal/tetragon/scenario"
	"github.com/tehmaze/bpf/internal/tetragonobj"
	"github.com/tehmaze/bpf/tetragon"
)

// uprobeName is the generic uprobe object for kernels from 6.1.
const uprobeName = "bpf_generic_uprobe_v61.o"

// uprobeMachine loads the generic uprobe object for the hook, or skips the test when the
// object or the kernel BTF are not available.
func uprobeMachine(t *testing.T, enc *Hook) *Machine {
	t.Helper()
	tetragonobj.Require(t)
	m, err := NewUprobeMachine(filepath.Join(tetragonobj.Dir(t), uprobeName), kernelbtf.Spec(t, "6.12"), WithHooks(enc))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// oracleUprobe runs the uprobe calls of a recorded case through the entry
// program of the generic uprobe object and compares what it does with what
// the agent recorded: whether the process was killed and the event the agent
// exported for it. A step that does not call the probed symbol has no event
// and no signal. It returns the number of steps that agree and how many of
// them posted an event.
func oracleUprobe(t *testing.T, dir string) (agree, posted int) {
	t.Helper()
	pol := parse(t, dir)
	hooks := pol.Hooks()
	if len(hooks) != 1 || hooks[0].Kind != tetragon.HookUprobe {
		t.Fatalf("a uprobe case has one uprobe, got %d hooks", len(hooks))
	}
	h := hooks[0]
	enc, err := Encode(h)
	if err != nil {
		t.Fatal(err)
	}
	enc.Mode = PolicyMode(pol)
	m := uprobeMachine(t, enc)
	if err := m.Load(enc); err != nil {
		t.Fatal(err)
	}

	set := readExport(t, dir)
	b, err := os.ReadFile(filepath.Join(dir, "outcomes.json"))
	if err != nil {
		t.Fatal(err)
	}
	o, err := scenario.ReadOutcomes(b)
	if err != nil {
		t.Fatal(err)
	}

	// The action of the event the agent exported for each process.
	recorded := map[uint32]string{}
	for _, e := range set.Events {
		if e.Kind == tetragon.EventUprobe && e.Observed != nil && e.Observed.PolicyName == pol.Name {
			recorded[e.Process.PID] = e.Observed.Action
		}
	}
	if len(recorded) == 0 {
		t.Fatal("the export has no uprobe event")
	}

	for _, s := range o.Steps {
		// Only the steps that call the symbol reach the probe; the others
		// run the same binary without it.
		if len(s.Argv) < 2 || s.Argv[1] != "uprobe" {
			if _, ok := recorded[uint32(s.PID)]; ok { //nolint:gosec // a process ID.
				t.Errorf("step %s: %v has an event, but does not call the symbol", s.Name, s.Argv)
			}
			continue
		}
		var proc *tetragon.Process
		for _, id := range slices.Sorted(mapKeys(set.Processes)) {
			if p := set.Processes[id]; int(p.PID) == s.PID && path.Base(p.Binary) == "tvw" {
				proc = p
			}
		}
		if proc == nil {
			t.Fatalf("step %s: no process %d in the export", s.Name, s.PID)
		}
		call := callOf(h, scenarioCall{proc: *proc, parent: set.Processes[proc.ParentExecID]})
		out, err := m.Run(call)
		if err != nil {
			t.Fatalf("step %s: %v", s.Name, err)
		}

		wantKilled := s.Signal == "SIGKILL"
		wantEvent, wantPosted := recorded[proc.PID]
		var problems []string
		if out.Killed() != wantKilled {
			problems = append(problems, fmt.Sprintf("signals %v, recorded killed %v", out.Signals, wantKilled))
		}
		if out.Posted != wantPosted {
			problems = append(problems, fmt.Sprintf("posted %v, recorded %v", out.Posted, wantPosted))
		}
		if out.Posted && wantPosted {
			if got := actionNames[out.Action]; got != wantEvent {
				problems = append(problems, fmt.Sprintf("event action %s, recorded %s", got, wantEvent))
			}
		}
		if len(problems) > 0 {
			t.Errorf("step %s: %s", s.Name, strings.Join(problems, "; "))
			continue
		}
		agree++
		if out.Posted {
			posted++
		}
	}
	if agree == 0 {
		t.Fatal("no uprobe call agrees")
	}
	return agree, posted
}
