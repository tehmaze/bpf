package bpfpolicy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/internal/harness/kernelbtf"
	"github.com/tehmaze/bpf/internal/tetragonobj"
	"github.com/tehmaze/bpf/tetragon"
)

// The generic kprobe objects for kernels from 6.1: the one for a program per
// hook, and the one for kprobe multi.
const (
	objectName = "bpf_generic_kprobe_v61.o"
	multiName  = "bpf_multi_kprobe_v61.o"

	returnObjectName = "bpf_generic_retkprobe_v61.o"
	returnMultiName  = "bpf_multi_retkprobe_v61.o"
)

const corpus = "../../../../tetragon/testdata/oracle/v1.8.0"

// machineFor loads object name with room for the given hooks, or skips the
// test when the objects or the kernel BTF are not available.
func machineFor(t *testing.T, name string, hooks ...*Hook) *Machine {
	t.Helper()
	tetragonobj.Require(t)
	obj := filepath.Join(tetragonobj.Dir(t), name)
	spec := kernelbtf.Spec(t, "6.12")
	m, err := NewMultiMachine(obj, spec, len(hooks), WithHooks(hooks...))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// usdtSkip is why the USDT cases are skipped.
const usdtSkip = "the generic USDT object is not modelled"

// oracleCases lists every recorded case of the corpus. A case with a reason
// is outside what the encoder and the model cover; it is skipped, and with
// unsupported set the test checks that the encoder refuses it with
// ErrUnsupported, so that a case that becomes covered shows up.
var oracleCases = []struct {
	name        string
	skip        string
	unsupported bool

	// replay says that the case is a sequence of calls of one process per
	// step, which the machine takes in order.
	replay bool

	// tracepoint says that the hooks are tracepoints, which run in the
	// generic tracepoint object.
	tracepoint bool

	// lsm says that the hook is an LSM hook, which runs in the generic LSM
	// objects.
	lsm bool

	// uprobe says that the hook is a uprobe, which runs in the generic
	// uprobe object.
	uprobe bool

	// refused says that the agent refuses to load the policy: the case has
	// no calls, and the parser must refuse it too.
	refused bool

	// knownBug names a known Tetragon bug this case exercises on the path
	// where a process execs into another binary: the evaluator and the
	// programs disagree there because the agent does not carry the match
	// across the exec. Such a difference is counted as a known bug, not a
	// failure, so it does not skew the agreement result; at least one call on
	// that path must differ, or the annotation is stale (the bug may be
	// fixed). A disagreement anywhere else still fails.
	knownBug string
}{
	{name: "filename_monitoring-adapted"},
	{name: "filename_monitoring_filtered-adapted"},
	{name: "followchildren"},
	{name: "followchildren-in", knownBug: "the agent does not carry a followChildren match across an exec into another binary"},
	{name: "followchildren-no-multi", knownBug: "the agent does not carry a followChildren match across an exec into another binary"},
	{name: "followchildren-notin", knownBug: "the agent does not carry a followChildren match across an exec into another binary"},
	{name: "hardlink-observe"},
	{name: "inmap-multi-shared-maps"},
	{name: "list-syscalls-tracepoint", refused: true},
	{name: "list-syscalls-tracepoint-adapted", tracepoint: true},
	{name: "lsm-observe", lsm: true},
	{name: "lsm-override", lsm: true},
	{name: "lsm-sigkill", lsm: true},
	{name: "matchargs-file"},
	{name: "matchargs-int"},
	{name: "matchargs-string"},
	{name: "matchbinaries-in"},
	{name: "matchbinaries-in-notin-mixed"},
	{name: "matchbinaries-mixed-operators"},
	{name: "matchbinaries-mixed-operators-no-multi"},
	{name: "matchbinaries-notin"},
	{name: "matchbinaries-postfix"},
	{name: "matchbinaries-prefix"},
	{name: "matchcapabilities"},
	{name: "matchcapabilitychanges"},
	{name: "matchcapabilitychanges-reset", replay: true},
	{name: "matchnamespacechanges"},
	{name: "matchnamespacechanges-reset", replay: true},
	{name: "matchnamespaces"},
	{name: "matchpids"},
	{name: "matchpids-followforks"},
	{name: "monitor-mode"},
	{name: "no-selectors-posts-all"},
	{name: "nopost"},
	{name: "openat_write"},
	{name: "override-errno"},
	{name: "ratelimit-global", skip: "Post options (rateLimit) are not modelled", unsupported: true},
	{name: "return-matchreturnargs"},
	{name: "selector-order-first-match"},
	{name: "selector-order-late-kill"},
	{name: "selectors-none-match"},
	{name: "sigkill-post-order"},
	{name: "signal-argsig"},
	{name: "sock-addr-port"},
	{name: "sock-mapped-addr"},
	{name: "sock-multi-shared-maps"},
	{name: "sock-reversed-range"},
	{name: "symlink-observe"},
	{name: "sys_clock_settime"},
	{name: "sys_mount"},
	{name: "sys_ptrace"},
	{name: "sys_setuid"},
	{name: "syscall-abi-bare-names", tracepoint: true},
	{name: "syscall-abi-explicit", tracepoint: true},
	{name: "syscall-i386-equal", tracepoint: true},
	{name: "syscall-i386-greater", tracepoint: true},
	{name: "syscall-i386-inmap", tracepoint: true},
	{name: "tcp-connect"},
	{name: "tcp-connect-only-local-addrs-adapted"},
	{name: "tcp-connect-with-selectors"},
	{name: "tracepoint-long-auto", tracepoint: true},
	{name: "uprobe-observe", uprobe: true},
	{name: "uprobe-override-all-regs", uprobe: true},
	{name: "uprobe-override-default", uprobe: true},
	{name: "uprobe-override-regs", uprobe: true},
	{name: "uprobe-set", skip: "the encoder has no Set action", unsupported: true},
	{name: "uprobe-sigkill", uprobe: true},
	{name: "uprobe-two-matchbinaries", skip: "the uprobe machine has one hook"},
	{name: "uprobe-two-matchbinaries-no-multi", skip: "the uprobe machine has one hook"},
	{name: "usdt-auto", skip: usdtSkip, unsupported: true},
	{name: "usdt-geturl", refused: true},
	{name: "usdt-index-past-end", skip: usdtSkip, unsupported: true},
	{name: "usdt-matchargs", skip: usdtSkip, unsupported: true},
	{name: "usdt-matchbinaries", skip: usdtSkip, unsupported: true},
	{name: "usdt-no-args-index", skip: usdtSkip, unsupported: true},
	{name: "usdt-observe", skip: usdtSkip, unsupported: true},
	{name: "usdt-override", skip: usdtSkip, unsupported: true},
	{name: "usdt-returnargs", skip: usdtSkip, unsupported: true},
	{name: "usdt-set", skip: usdtSkip, unsupported: true},
	{name: "usdt-set-index-past-end", refused: true},
	{name: "usdt-set-register", skip: usdtSkip, unsupported: true},
	{name: "usdt-set-second", skip: usdtSkip, unsupported: true},
	{name: "usdt-sigkill", skip: usdtSkip, unsupported: true},
	{name: "usdt-string", skip: usdtSkip, unsupported: true},
	{name: "usdt-twice", skip: usdtSkip, unsupported: true},
	{name: "usdt-two-inmap", skip: usdtSkip, unsupported: true},
	{name: "usdt-two-inmap-no-multi", skip: usdtSkip, unsupported: true},
	{name: "usdt-two-matchbinaries", skip: usdtSkip, unsupported: true},
	{name: "usdt-two-matchbinaries-no-multi", skip: usdtSkip, unsupported: true},
	{name: "usdt-two-string-filters", skip: usdtSkip, unsupported: true},
	{name: "usdt-two-strings", skip: usdtSkip, unsupported: true},
	{name: "usdt-unknown-form", skip: usdtSkip, unsupported: true},
	{name: "usdt-unknown-register", skip: usdtSkip, unsupported: true},
	{name: "usdt-unknown-register-after", skip: usdtSkip, unsupported: true},
	{name: "write"},
}

func TestBPFOracle(t *testing.T) {
	tetragonobj.Require(t)
	dirs, err := filepath.Glob(filepath.Join(corpus, "*", "policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, c := range oracleCases {
		listed[c.name] = true
	}
	for _, d := range dirs {
		if n := filepath.Base(filepath.Dir(d)); !listed[n] {
			t.Errorf("case %s is not in the table", n)
		}
	}

	var agree, covered, skipped, refused, known int
	for _, c := range oracleCases {
		t.Run(c.name, func(t *testing.T) {
			dir := filepath.Join(corpus, c.name)
			if c.refused {
				refused++
				checkRefused(t, dir)
				return
			}
			if c.skip != "" {
				skipped++
				if c.unsupported {
					if err := encodeAll(t, dir); !errors.Is(err, ErrUnsupported) {
						t.Errorf("listed as unsupported (%s), but encoding gives %v", c.skip, err)
					}
				}
				t.Skip(c.skip)
			}
			var n, p, k int
			switch {
			case c.replay:
				n, p = oracleReplay(t, dir)
			case c.tracepoint:
				n, p = oracleTracepoint(t, dir)
			case c.lsm:
				n, p = oracleLSM(t, dir)
			case c.uprobe:
				n, p = oracleUprobe(t, dir)
			default:
				n, p, k = oracleCase(t, dir, c.knownBug)
			}
			covered++
			agree += n
			known += k
			t.Logf("%d calls agree, %d of them posted", n, p)
		})
	}
	t.Logf("%d cases agree on %d calls, %d known bugs, %d refused as the agent does, %d skipped", covered, agree, known, refused, skipped)
}

// checkRefused checks a case whose policy the agent refuses to load: it has
// the message of the agent and no events, and the parser refuses the policy
// as well.
func checkRefused(t *testing.T, dir string) {
	t.Helper()
	msg, err := os.ReadFile(filepath.Join(dir, "refusal.txt"))
	if err != nil {
		t.Fatalf("a refused case has the message of the agent: %v", err)
	}
	if !strings.Contains(string(msg), "level=error") {
		t.Errorf("refusal.txt is not an error of the agent: %q", msg)
	}
	if _, err := tetragon.ParseFile(filepath.Join(dir, "policy.yaml"), tetragon.ParseOptions{Release: tetragon.ReleaseLatest}); err == nil {
		t.Error("the agent refuses the policy, but it parses")
	}
}

// encodeAll encodes the hooks of the policy of a case and returns the first
// error.
func encodeAll(t *testing.T, dir string) error {
	t.Helper()
	pol := parse(t, dir)
	for _, h := range pol.Hooks() {
		if _, err := Encode(h); err != nil {
			return err
		}
	}
	return nil
}

func parse(t *testing.T, dir string) *tetragon.Policy {
	t.Helper()
	ps, err := tetragon.ParseFile(filepath.Join(dir, "policy.yaml"), tetragon.ParseOptions{Release: tetragon.ReleaseLatest})
	if err != nil {
		t.Fatal(err)
	}
	return ps[0]
}

// agentArg reports whether the scenario of the case passes flag to the
// agent.
func agentArg(t *testing.T, dir, flag string) bool {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "scenario.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "agent_args:") && strings.Contains(line, flag) {
			return true
		}
	}
	return false
}

// policyMachines loads the hooks of a policy into machines, one per hook
// and indexed like them. Every hook has its own program and maps when the
// agent runs without kprobe multi. With it, one program set serves all hooks,
// so the machines of the hooks are one: the hooks find their configuration by
// index and share the filter maps.
func policyMachines(t *testing.T, dir string, pol *tetragon.Policy) (machines []*Machine, multi bool, rank []uint32) {
	t.Helper()
	multi = !agentArg(t, dir, "--disable-kprobe-multi")
	machines, rank = loadMachines(t, pol, multi)
	return machines, multi, rank
}

// loadMachines is policyMachines for a policy with or without kprobe multi.
// rank is the position of each hook among those with a return probe.
func loadMachines(t *testing.T, pol *tetragon.Policy, multi bool) (machines []*Machine, rank []uint32) {
	t.Helper()
	hooks := pol.Hooks()
	machines = make([]*Machine, len(hooks))
	rank = make([]uint32, len(hooks))
	encs := make([]*Hook, len(hooks))
	var nret int
	for i, h := range hooks {
		enc, err := Encode(h)
		if err != nil {
			t.Fatalf("hook %d: %v", i, err)
		}
		enc.Mode = PolicyMode(pol)
		encs[i] = enc
		if h.Return {
			rank[i] = uint32(nret) //nolint:gosec // a small count.
			nret++
		}
	}
	if multi {
		machines[0] = machineFor(t, multiName, encs...)
		if nret > 0 {
			returnMachineFor(t, returnMultiName, nret, machines[0])
		}
		for i := range machines {
			machines[i] = machines[0]
		}
	}
	for i, h := range hooks {
		at, retAt := uint32(0), uint32(0)
		if multi {
			at, retAt = uint32(i), rank[i] //nolint:gosec // a small count.
		} else {
			machines[i] = machineFor(t, objectName, encs[i])
			if h.Return {
				returnMachineFor(t, returnObjectName, 1, machines[i])
			}
		}
		if err := machines[i].LoadAt(at, encs[i]); err != nil {
			t.Fatalf("hook %d: %v", i, err)
		}
		if h.Return {
			if err := machines[i].LoadReturnAt(retAt, encs[i]); err != nil {
				t.Fatalf("hook %d: %v", i, err)
			}
		}
	}
	return machines, rank
}

// returnMachineFor loads the object of the return probes called name with
// room for the given number of hooks, and attaches it to entry.
func returnMachineFor(t *testing.T, name string, hooks int, entry *Machine) *Machine {
	t.Helper()
	spec := kernelbtf.Spec(t, "6.12")
	m, err := NewReturnMachine(filepath.Join(tetragonobj.Dir(t), name), spec, hooks, entry)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// oracleCase runs the calls of a case through the programs of every hook and
// compares each outcome with the verdict of the evaluator for that hook. It
// returns the number of (call, hook) pairs that agree.
func oracleCase(t *testing.T, dir, knownBug string) (agree, posted, known int) {
	t.Helper()
	pol := parse(t, dir)
	hooks := pol.Hooks()
	machines, multi, rank := policyMachines(t, dir, pol)
	ev, err := tetragon.NewEvaluatorOptions(pol, tetragon.EvalOptions{NoKprobeMulti: !multi})
	if err != nil {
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
	// The export shows a process as it was at exec; the helper's report of
	// its state at the hook is next to it.
	if cf, err := os.Open(filepath.Join(dir, "current.jsonl")); err == nil {
		defer func() { _ = cf.Close() }()
		if err := set.ApplyCurrent(cf, "current.jsonl"); err != nil {
			t.Fatal(err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}

	calls := callsOf(t, dir, pol, set)
	if len(calls) == 0 {
		t.Fatal("the case has no call")
	}
	for _, c := range calls[:len(calls):len(calls)] {
		calls = append(calls, variants(c)...)
	}

	var reached int
	for _, c := range calls {
		for i, h := range hooks {
			if normFn(h.Call) != c.fn {
				continue
			}
			reached++
			c := sized(h, c)
			want, got, err := compare(ev, machines[i], h, c, multi, i, rank[i])
			switch {
			case err != nil:
				t.Errorf("%s: hook %d: %v", c.where, i, err)
			case want != got && knownBug != "" && strings.HasSuffix(c.where, "(other binary)"):
				known++
				t.Logf("%s: %s hook %d %s%s: known bug (%s): programs %s, evaluator %s", c.where, c.proc.Binary, i, c.fn, fmtArgs(c.args), knownBug, got, want)
			case want != got:
				t.Errorf("%s: %s hook %d %s%s: programs %s, evaluator %s", c.where, c.proc.Binary, i, c.fn, fmtArgs(c.args), got, want)
			default:
				agree++
				if got.posted {
					posted++
				}
			}
		}
	}
	if reached == 0 {
		t.Fatal("no call reaches a hook")
	}
	if knownBug != "" && known == 0 {
		t.Errorf("knownBug is set (%s), but every call agrees; the bug may be fixed", knownBug)
	}
	return agree, posted, known
}

func fmtArgs(args []rawArg) string {
	var s []string
	for _, a := range args {
		switch a.kind {
		case rawNum:
			s = append(s, fmt.Sprint(int64(a.n))) //nolint:gosec // register image.
		case rawSock:
			s = append(s, fmt.Sprintf("%+v", a.sock))
		default:
			s = append(s, fmt.Sprintf("%q", a.s))
		}
	}
	return " (" + strings.Join(s, ", ") + ")"
}

// compare runs call c in the programs of a hook and asks the evaluator about
// it.
func compare(ev *tetragon.Evaluator, m *Machine, h *tetragon.Hook, c scenarioCall, multi bool, idx int, rank uint32) (want, got result, err error) {
	e, err := eventOf(h, c)
	if err != nil {
		return want, got, err
	}
	vs, err := ev.EvaluateAll(e)
	if err != nil {
		return want, got, err
	}
	for _, v := range vs {
		if v.Hook != nil && v.Hook.Index == h.Index {
			want = verdictOf(v)
		}
	}
	call := callOf(h, c)
	if multi {
		call.Hook, call.ReturnHook = uint32(idx), rank //nolint:gosec // a small count.
	}
	out, err := m.Run(call)
	if err != nil {
		return want, got, err
	}
	if out.Posted {
		if err := checkArgs(h, c, out.Args); err != nil {
			return want, got, err
		}
	}
	return want, outcomeOf(out), nil
}

// result is what the two sides are compared on.
type result struct {
	posted   bool
	action   string
	signal   int64
	override int64

	// retAction is the action of the return event.
	retAction string
}

func (r result) String() string {
	var s []string
	if r.posted {
		s = append(s, "posted "+r.action)
	}
	if r.retAction != "" && r.retAction != r.action {
		s = append(s, "return action "+r.retAction)
	}
	if r.signal != 0 {
		s = append(s, fmt.Sprintf("signal %d", r.signal))
	}
	if r.override != 0 {
		s = append(s, fmt.Sprintf("override %d", r.override))
	}
	if len(s) == 0 {
		return "silent"
	}
	return strings.Join(s, ", ")
}

func outcomeOf(o *Outcome) result {
	r := result{posted: o.Posted}
	if o.Posted {
		r.action = map[uint64]string{0: "Post", 2: "Sigkill", 4: "Override", 9: "Signal"}[o.Action]
		if r.action == "" {
			r.action = fmt.Sprintf("action %d", o.Action)
		}
	}
	if o.ReturnPosted && o.Posted {
		r.retAction = map[uint64]string{0: "Post", 2: "Sigkill", 4: "Override", 9: "Signal"}[o.ReturnAction]
	}
	if n := len(o.Signals); n > 0 {
		r.signal = o.Signals[n-1]
	}
	if n := len(o.Overrides); n > 0 {
		r.override = o.Overrides[n-1]
	}
	return r
}

func verdictOf(v *tetragon.Verdict) result {
	var r result
	if v.Posted {
		r.posted = true
		r.action = string(v.Action)
		if r.action == "" {
			r.action = string(tetragon.ActionPost)
		}
	}
	if v.Posted && v.Hook != nil && v.Hook.Return {
		r.retAction = string(v.ReturnAction)
		if r.retAction == "" {
			r.retAction = string(tetragon.ActionPost)
		}
	}
	r.signal = int64(v.Signal)
	if v.Override {
		r.override = int64(v.Errno)
	}
	return r
}

// eventOf is call c as the evaluator sees it at hook h.
func eventOf(h *tetragon.Hook, c scenarioCall) (*tetragon.Event, error) {
	e := &tetragon.Event{
		Kind:     tetragon.EventKprobe,
		Function: c.fn,
		Process:  c.proc,
		Parent:   c.parent,
	}
	if h.Syscall {
		e.Function = "__x64_" + c.fn
	}
	for _, a := range h.Args {
		if a.Type == "nop" {
			continue
		}
		if int(a.Index) >= len(c.args) {
			return nil, fmt.Errorf("the call has no argument %d", a.Index)
		}
		r := c.args[int(a.Index)]
		var v tetragon.Value
		switch a.Type {
		case "int":
			v = tetragon.Value{Kind: tetragon.ValueInt, Type: a.Type, Int: int64(int32(r.n))} //nolint:gosec // an int argument is 32 bits.
		case "uint32", "size_t":
			v = tetragon.Value{Kind: tetragon.ValueUint, Type: a.Type, Uint: uint64(uint32(r.n))} //nolint:gosec // 32 bits.
		case "char_buf":
			v = tetragon.Value{Kind: tetragon.ValueBytes, Type: a.Type, Bytes: []byte(r.s)}
		case "string":
			v = tetragon.Value{Kind: tetragon.ValueString, Type: a.Type, Str: r.s}
		case "file", "path":
			v = tetragon.Value{Kind: tetragon.ValuePath, Type: a.Type, Str: r.s, Permission: "-rw-r--r--"}
		case "sock":
			sk := r.sock
			v = tetragon.Value{Kind: tetragon.ValueSock, Type: a.Type, Sock: &sk}
		default:
			return nil, fmt.Errorf("argument type %q", a.Type)
		}
		e.Args = append(e.Args, v)
	}
	if h.Return {
		e.Return = &tetragon.Value{Kind: tetragon.ValueInt, Type: "int", Int: int64(int32(c.ret))} //nolint:gosec // an int return value is 32 bits.
	}
	return e, nil
}

// callOf is call c as the machine of hook h sees it.
func callOf(h *tetragon.Hook, c scenarioCall) Call {
	p := c.proc
	out := Call{
		Process: Process{PID: p.PID, TGID: p.PID, UID: p.UID, Binary: p.Binary, Comm: commOf(p.Binary)},
		Syscall: h.Syscall,
	}
	if c.parent != nil {
		out.Process.PPID = c.parent.PID
		// A parent with the process's own ID is the exec before this
		// one: the process ran its binary before.
		if c.parent.PID == p.PID {
			out.Process.Execs = []string{c.parent.Binary}
		}
	}
	out.Process.NSPID = p.NSPID
	out.Return, out.Result = h.Return, c.ret
	out.Process.Namespaces = inums(p.Namespaces)
	out.Process.ExecNamespaces = inums(p.ExecNamespaces)
	if p.CapsKnown {
		out.Process.Caps = capsOf(p.Caps)
	}
	if p.ExecCaps != nil {
		x := capsOf(*p.ExecCaps)
		out.Process.ExecCaps = &x
	}
	for _, r := range c.args {
		switch r.kind {
		case rawStr:
			out.Args = append(out.Args, Arg{Str: r.s, Text: true})
		case rawFile:
			out.Args = append(out.Args, Arg{File: &File{Path: r.s, Mode: 0o100644}})
		case rawSock:
			sk, err := sockOf(r.sock)
			if err != nil {
				panic(err)
			}
			out.Args = append(out.Args, Arg{Sock: &sk})
		default:
			out.Args = append(out.Args, Arg{Int: r.n})
		}
	}
	return out
}

func commOf(binary string) string {
	c := path.Base(binary)
	return c[:min(len(c), 15)]
}

// checkArgs compares the arguments in a posted event with what the call
// passed. Each argument starts with a status word, zero when it could be
// read; then an int is its 32 bits, a string a length and the bytes, and a
// file the same followed by its flags and permission bits.
func checkArgs(h *tetragon.Hook, c scenarioCall, b []byte) error {
	word := func() (uint32, error) {
		if len(b) < 4 {
			return 0, fmt.Errorf("the event has %d bytes left of its arguments", len(b))
		}
		v := binary.LittleEndian.Uint32(b)
		b = b[4:]
		return v, nil
	}
	for _, a := range h.Args {
		r := c.args[int(a.Index)]
		status, err := word()
		if err != nil {
			return err
		}
		if status != 0 {
			// A string that could not be read has no content; the call
			// passed a null pointer.
			if r.kind != rawNum {
				return fmt.Errorf("argument %d is not readable (status %#x)", a.Index, status)
			}
			continue
		}
		switch a.Type {
		case "nop":
			// Only the status word.
		case "uint32":
			v, err := word()
			if err != nil {
				return err
			}
			if v != uint32(r.n) { //nolint:gosec // a 32-bit argument.
				return fmt.Errorf("argument %d is %d in the event, %d in the call", a.Index, v, uint32(r.n)) //nolint:gosec // as above.
			}
		case "size_t":
			lo, err := word()
			if err != nil {
				return err
			}
			if _, err := word(); err != nil {
				return err
			}
			if lo != uint32(r.n) { //nolint:gosec // a size below 4 GiB.
				return fmt.Errorf("argument %d is %d in the event, %d in the call", a.Index, lo, uint32(r.n)) //nolint:gosec // as above.
			}
		case "char_buf":
			// The size and the size before the buffer was cut, then the
			// bytes.
			n, err := word()
			if err != nil {
				return err
			}
			if _, err := word(); err != nil {
				return err
			}
			if uint32(len(b)) < n {
				return fmt.Errorf("argument %d: %d bytes of %d", a.Index, len(b), n)
			}
			s := string(b[:n])
			b = b[n:]
			if r.kind != rawNum && s != r.s {
				return fmt.Errorf("argument %d is %q in the event, %q in the call", a.Index, s, r.s)
			}
		case "int":
			v, err := word()
			if err != nil {
				return err
			}
			if int32(v) != int32(r.n) { //nolint:gosec // an int argument is 32 bits.
				return fmt.Errorf("argument %d is %d in the event, %d in the call", a.Index, int32(v), int32(r.n)) //nolint:gosec // as above.
			}
		case "sock":
			var err error
			if b, err = checkSock(a.Index, r.sock, b); err != nil {
				return err
			}
		case "string", "file", "path":
			n, err := word()
			if err != nil {
				return err
			}
			if uint32(len(b)) < n {
				return fmt.Errorf("argument %d: %d bytes of %d", a.Index, len(b), n)
			}
			s := string(b[:n])
			b = b[n:]
			if a.Type != "string" {
				if len(b) < 6 {
					return fmt.Errorf("argument %d: no flags and permission", a.Index)
				}
				b = b[6:]
			}
			if r.kind != rawNum && s != r.s {
				return fmt.Errorf("argument %d is %q in the event, %q in the call", a.Index, s, r.s)
			}
		}
	}
	return nil
}

// inums are the inode numbers of namespaces.
func inums(ns map[string]tetragon.Namespace) map[string]uint32 {
	if ns == nil {
		return nil
	}
	out := map[string]uint32{}
	for k, v := range ns {
		out[k] = v.Inum
	}
	return out
}

func capsOf(c tetragon.Capabilities) Capabilities {
	mask := func(names []string) uint64 {
		m, err := CapabilityMask(names)
		if err != nil {
			panic(err)
		}
		return m
	}
	return Capabilities{Permitted: mask(c.Permitted), Effective: mask(c.Effective), Inheritable: mask(c.Inheritable)}
}
