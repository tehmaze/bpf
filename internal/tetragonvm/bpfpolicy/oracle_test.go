package bpfpolicy

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/tracingpolicy"
)

// Where the tests find what ebpf/object's TestTetragonObjects fetched: the
// objects of the pinned release and the BTF of the 6.12 test kernel.
const (
	objectsDir = "bpf-tetragon/5ed9088a1582131d"
	kernelBTF  = "bpf-loadcheck/0845b631b4396741-amd64/vmlinux.btf"

	// objectName is the generic kprobe object for kernels from 6.1.
	objectName = "bpf_generic_kprobe_v61.o"
)

const corpus = "../../../tracingpolicy/testdata/oracle/v1.8.0"

// machine loads the object, or skips the test when the cache lacks it.
func machine(t *testing.T) *Machine {
	t.Helper()
	if os.Getenv("BPF_TETRAGON_OBJECTS") != "1" {
		t.Skip("set BPF_TETRAGON_OBJECTS=1 to run Tetragon's BPF objects")
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Skip(err)
	}
	obj := filepath.Join(cache, objectsDir, objectName)
	if _, err := os.Stat(obj); err != nil {
		t.Skipf("no Tetragon objects in the cache: %v", err)
	}
	spec, err := btf.LoadFile(filepath.Join(cache, kernelBTF))
	if errors.Is(err, fs.ErrNotExist) {
		t.Skipf("no kernel BTF in the cache: %v", err)
	} else if err != nil {
		t.Fatal(err)
	}
	m, err := NewMachine(obj, spec)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// silentCall is a call that the agent saw and did not post, or one that
// only the programs get to see.
type silentCall struct {
	why  string
	pid  uint32
	path string
}

func TestBPFOracle(t *testing.T) {
	for _, name := range []string{"sigkill-post-order"} {
		t.Run(name, func(t *testing.T) {
			m := machine(t)
			oracleCase(t, m, filepath.Join(corpus, name))
		})
	}
}

// fileEvent is a call of the hook as the evaluator sees it.
type fileEvent struct {
	call  Call
	event *tracingpolicy.Event
	where string
}

func oracleCase(t *testing.T, m *Machine, dir string) {
	ps, err := tracingpolicy.ParseFile(filepath.Join(dir, "policy.yaml"), tracingpolicy.ParseOptions{Release: tracingpolicy.ReleaseLatest})
	if err != nil {
		t.Fatal(err)
	}
	pol := ps[0]
	hooks := pol.Hooks()
	if len(hooks) != 1 {
		t.Fatalf("%d hooks, want one", len(hooks))
	}
	h, err := Encode(hooks[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Load(h); err != nil {
		t.Fatal(err)
	}
	// The scenario runs the agent without kprobe multi, so every hook has
	// its own maps, as modelled here.
	ev, err := tracingpolicy.NewEvaluatorOptions(pol, tracingpolicy.EvalOptions{NoKprobeMulti: true})
	if err != nil {
		t.Fatal(err)
	}

	f, err := os.Open(filepath.Join(dir, "export.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	set, err := tracingpolicy.ReadExport(f, "export.json")
	if err != nil {
		t.Fatal(err)
	}

	var calls []fileEvent
	for _, e := range set.Events {
		if e.Kind != tracingpolicy.EventKprobe || e.Function != hooks[0].Call || len(e.Args) != 1 {
			continue
		}
		calls = append(calls, fileEvent{call: callOf(e), event: e, where: e.Pos.String()})
	}
	if len(calls) == 0 {
		t.Fatal("the export has no kprobe event")
	}

	// The steps of the scenario that the agent did not post: the call
	// still reached the hook. Its process is the one the export knows by
	// pid.
	for _, s := range silentSteps(t, dir) {
		var proc *tracingpolicy.Process
		for _, p := range set.Processes {
			if p.PID == s.pid {
				proc = p
			}
		}
		if proc == nil {
			t.Fatalf("no process %d in the export", s.pid)
		}
		calls = append(calls, synth(calls[0].event, proc, s.path, "step "+s.why))
	}

	// Calls from other processes and with other paths reach the same hook.
	other := *calls[0].event.Parent
	other.PID, other.Binary = 90, "/usr/bin/other"
	for _, p := range []string{"/tmp/ko-first-9", "/tmp/ko-last-9"} {
		calls = append(calls, synth(calls[0].event, &other, p, "other binary"))
	}
	own := calls[0].event.Process
	for _, p := range []string{"/etc/ld.so.cache", "/tmp/ko-fir", "/tmp/KO-first-1", "/tmp/ko-first", "/usr/lib/libc.so.6"} {
		calls = append(calls, synth(calls[0].event, &own, p, "own binary"))
	}

	for _, c := range calls {
		out, err := m.Run(c.call)
		if err != nil {
			t.Errorf("%s: %s: %v", c.where, c.call.Args[0].File.Path, err)
			continue
		}
		vs, err := ev.EvaluateAll(c.event)
		if err != nil {
			t.Fatal(err)
		}
		want := verdictOf(vs)
		got := outcomeOf(out)
		if got != want {
			t.Errorf("%s: %s %s: programs %s, evaluator %s", c.where, c.call.Process.Binary, c.call.Args[0].File.Path, got, want)
			continue
		}
		if out.Posted {
			// The event carries the argument as a status word, the length
			// and the path.
			if len(out.Args) < 8 {
				t.Errorf("%s: event with %d bytes of arguments", c.where, len(out.Args))
				continue
			}
			n := int(binary.LittleEndian.Uint32(out.Args[4:]))
			if len(out.Args) < 8+n || string(out.Args[8:8+n]) != c.call.Args[0].File.Path {
				t.Errorf("%s: the event has the path %q, want %q", c.where, out.Args[8:min(len(out.Args), 8+n)], c.call.Args[0].File.Path)
			}
		}
		t.Logf("%s %s: %s", c.call.Process.Binary, c.call.Args[0].File.Path, got)
	}
}

// result is what the two sides are compared on.
type result struct {
	posted bool
	action string
	killed bool
}

func (r result) String() string {
	if !r.posted && !r.killed {
		return "silent"
	}
	s := "not posted"
	if r.posted {
		s = "posted " + r.action
	}
	if r.killed {
		s += ", killed"
	}
	return s
}

func outcomeOf(o *Outcome) result {
	r := result{posted: o.Posted, killed: o.Killed()}
	if o.Posted {
		r.action = map[uint64]string{0: "Post", 2: "Sigkill", 4: "Override", 9: "Signal"}[o.Action]
		if r.action == "" {
			r.action = fmt.Sprintf("action %d", o.Action)
		}
	}
	return r
}

func verdictOf(vs []*tracingpolicy.Verdict) result {
	var r result
	for _, v := range vs {
		if v.Killed {
			r.killed = true
		}
		if v.Posted && !r.posted {
			r.posted = true
			r.action = string(v.Action)
			if r.action == "" {
				r.action = string(tracingpolicy.ActionPost)
			}
		}
	}
	return r
}

func callOf(e *tracingpolicy.Event) Call {
	p := e.Process
	return Call{
		Process: Process{PID: p.PID, TGID: p.PID, UID: p.UID, Binary: p.Binary, Comm: commOf(p.Binary)},
		Args:    []Arg{{File: &File{Path: e.Args[0].Str, Mode: 0o100644}}},
	}
}

func commOf(binary string) string {
	c := path.Base(binary)
	return c[:min(len(c), 15)]
}

// synth makes a call of the hook by proc on file, with the shape of the
// event like.
func synth(like *tracingpolicy.Event, proc *tracingpolicy.Process, file, where string) fileEvent {
	e := *like
	e.Process = *proc
	e.Observed = nil
	e.Args = []tracingpolicy.Value{{Kind: tracingpolicy.ValuePath, Type: "file", Str: file, Permission: "-rw-r--r--"}}
	return fileEvent{call: callOf(&e), event: &e, where: where}
}

// silentSteps are the steps of a scenario that opened a file and have no
// event in the export.
func silentSteps(t *testing.T, dir string) []silentCall {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "outcomes.json"))
	if err != nil {
		t.Fatal(err)
	}
	var o struct {
		Steps []struct {
			Name string   `json:"name"`
			Argv []string `json:"argv"`
			PID  uint32   `json:"pid"`
		} `json:"steps"`
	}
	if err := json.Unmarshal(b, &o); err != nil {
		t.Fatal(err)
	}
	ex, err := os.ReadFile(filepath.Join(dir, "export.json"))
	if err != nil {
		t.Fatal(err)
	}
	var out []silentCall
	for _, s := range o.Steps {
		if len(s.Argv) < 3 || s.Argv[1] != "open" {
			continue
		}
		if strings.Contains(string(ex), fmt.Sprintf(`"file_arg":{"path":%q`, s.Argv[2])) {
			continue
		}
		out = append(out, silentCall{why: s.Name, pid: s.PID, path: s.Argv[2]})
	}
	return out
}
