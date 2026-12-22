package bpfpolicy

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/internal/harness/kernelbtf"
	"github.com/tehmaze/bpf/internal/tetragon/scenario"
	"github.com/tehmaze/bpf/internal/tetragonobj"
	"github.com/tehmaze/bpf/tetragon"
)

// The generic LSM objects for kernels from 6.1: the core one, which the sensor
// attaches to the hook, and the output one its tail calls reach.
const (
	lsmCoreName   = "bpf_generic_lsm_core_v61.o"
	lsmOutputName = "bpf_generic_lsm_output_v61.o"
)

// lsmMachine loads the generic LSM objects for the LSM hook, with the encoded
// hooks to load in them, or skips the test
// when the objects or the kernel BTF are not available.
func lsmMachine(t *testing.T, hook string, hooks ...*Hook) *Machine {
	t.Helper()
	tetragonobj.Require(t)
	dir := tetragonobj.Dir(t)
	m, err := NewLSMMachine(filepath.Join(dir, lsmCoreName), filepath.Join(dir, lsmOutputName), kernelbtf.Spec(t, "6.12"), hook, WithHooks(hooks...))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// actionNames are the names of the actions in the numbering of the selector
// encoding, as the export shows them.
var actionNames = map[uint64]string{
	0: "KPROBE_ACTION_POST",
	2: "KPROBE_ACTION_SIGKILL",
	4: "KPROBE_ACTION_OVERRIDE",
	9: "KPROBE_ACTION_SIGNAL",
}

// oracleLSM runs the file opens of a recorded LSM case through the programs
// of its hook, and compares what they do with what the agent recorded: the
// error the open returned, whether the process was killed, and the event the
// agent exported for the process. It returns the number of opens that agree
// and how many of them posted an event.
func oracleLSM(t *testing.T, dir string) (agree, posted int) {
	t.Helper()
	pol := parse(t, dir)
	hooks := pol.Hooks()
	if len(hooks) != 1 || hooks[0].Kind != tetragon.HookLSM {
		t.Fatalf("an LSM case has one LSM hook, got %d", len(hooks))
	}
	h := hooks[0]
	enc, err := Encode(h)
	if err != nil {
		t.Fatal(err)
	}
	enc.Mode = PolicyMode(pol)
	m := lsmMachine(t, h.Call, enc)
	if err := m.Load(enc); err != nil {
		t.Fatal(err)
	}

	f, err := os.Open(filepath.Join(dir, "export.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	set, err := tetragon.ReadExport(f, "export.json")
	if err != nil {
		t.Fatal(err)
	}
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
		if e.Kind == tetragon.EventLSM && e.Observed != nil && e.Observed.PolicyName == pol.Name {
			recorded[e.Process.PID] = e.Observed.Action
		}
	}

	for _, s := range o.Steps {
		args := s.Argv[1:]
		if len(args) < 2 || args[0] != "open" {
			t.Fatalf("step %s: %v is not an open", s.Name, args)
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
		path0 := file(args[1])
		call := callOf(h, scenarioCall{proc: *proc, parent: set.Processes[proc.ParentExecID], args: []rawArg{path0}})
		out, err := m.Run(call)
		if err != nil {
			t.Fatalf("step %s: %v", s.Name, err)
		}

		// The hook answers 0 to let the open go on, or a negative error
		// number to refuse it.
		var wantVerdict int32
		if r := s.Result; r != nil {
			wantVerdict = -int32(r.Errno) //nolint:gosec // an error number.
		}
		wantKilled := s.Signal == "SIGKILL"
		wantEvent, wantPosted := recorded[proc.PID]
		var problems []string
		if got := int32(out.Return); got != wantVerdict { //nolint:gosec // the 32-bit answer of the hook.
			problems = append(problems, fmt.Sprintf("verdict %d, recorded %d", got, wantVerdict))
		}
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
			if err := checkArgs(h, scenarioCall{args: []rawArg{path0}}, out.Args); err != nil {
				problems = append(problems, err.Error())
			}
		}
		if len(problems) > 0 {
			t.Errorf("step %s (%s): %s", s.Name, args[1], strings.Join(problems, "; "))
			continue
		}
		agree++
		if out.Posted {
			posted++
		}
	}
	if agree == 0 {
		t.Fatal("no open agrees")
	}
	return agree, posted
}

func mapKeys[K comparable, V any](m map[K]V) func(func(K) bool) {
	return func(yield func(K) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// TestLSMMachineNeedsHook checks that a hook the kernel BTF does not have is
// refused when the call is made.
func TestLSMMachineNeedsHook(t *testing.T) {
	m := lsmMachine(t, "no_such_hook")
	_, err := m.Run(Call{Process: Process{PID: 1, TGID: 1, Binary: "/bin/x", Comm: "x"}, Args: []Arg{{File: &File{Path: "/x", Mode: 0o100644}}}})
	if !errors.Is(err, ctx.ErrNoFunc) {
		t.Fatalf("a hook without a prototype gives %v", err)
	}
}
