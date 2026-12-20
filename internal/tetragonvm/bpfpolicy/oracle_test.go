package bpfpolicy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/internal/tetragonobj"
	"github.com/tehmaze/bpf/tracingpolicy"
)

// objectName is the generic kprobe object for kernels from 6.1.
const objectName = "bpf_generic_kprobe_v61.o"

const corpus = "../../../tracingpolicy/testdata/oracle/v1.8.0"

// machine loads the object, or skips the test when the objects or the
// kernel BTF are not available.
func machine(t *testing.T) *Machine {
	t.Helper()
	tetragonobj.Require(t)
	obj := filepath.Join(tetragonobj.Dir(t), objectName)
	spec := tetragonobj.KernelBTF(t, "6.12")
	if spec == nil {
		t.Skip("no 6.12 kernel BTF in the cache")
	}
	m, err := NewMachine(obj, spec)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// oracleCases lists every recorded case of the corpus. A case with a reason
// is outside what the encoder and the model cover; it is skipped, and with
// unsupported set the test checks that the encoder refuses it with
// ErrUnsupported, so that a case that becomes covered shows up.
var oracleCases = []struct {
	name        string
	skip        string
	unsupported bool
}{
	{name: "filename_monitoring-adapted", skip: "return probes (matchReturnArgs and return values) are not modelled", unsupported: true},
	{name: "filename_monitoring_filtered-adapted", skip: "return probes (matchReturnArgs and return values) are not modelled", unsupported: true},
	{name: "followchildren", skip: "matchBinaries followChildren needs the binary-set map and the ancestry of the process", unsupported: true},
	{name: "hardlink-observe"},
	{name: "list-syscalls-tracepoint", skip: "tracepoint hooks use another object", unsupported: false},
	{name: "list-syscalls-tracepoint-adapted", skip: "tracepoint hooks use another object", unsupported: false},
	{name: "matchargs-file"},
	{name: "matchargs-int"},
	{name: "matchargs-string"},
	{name: "matchbinaries-in"},
	{name: "matchbinaries-in-notin-mixed", skip: "with kprobe multi the hooks share one matchBinaries and the machines of the hooks do not", unsupported: false},
	{name: "matchbinaries-mixed-operators", skip: "with kprobe multi the hooks share one matchBinaries and the machines of the hooks do not", unsupported: false},
	{name: "matchbinaries-mixed-operators-no-multi", skip: "Postfix in matchBinaries: the programs do not match the recorded agent and the cause is not found yet", unsupported: false},
	{name: "matchbinaries-notin"},
	{name: "matchbinaries-postfix", skip: "Postfix in matchBinaries: the programs do not match the recorded agent and the cause is not found yet", unsupported: false},
	{name: "matchbinaries-prefix"},
	{name: "matchcapabilities"},
	{name: "matchcapabilitychanges"},
	{name: "matchcapabilitychanges-reset", skip: "stateful case: the baseline moves between steps, which the machine does not replay", unsupported: false},
	{name: "matchnamespacechanges"},
	{name: "matchnamespacechanges-reset", skip: "stateful case: the baseline moves between steps, which the machine does not replay", unsupported: false},
	{name: "matchnamespaces"},
	{name: "matchpids"},
	{name: "matchpids-followforks"},
	{name: "monitor-mode"},
	{name: "no-selectors-posts-all"},
	{name: "nopost"},
	{name: "openat_write", skip: "return probes (matchReturnArgs and return values) are not modelled", unsupported: true},
	{name: "override-errno"},
	{name: "ratelimit-global", skip: "Post options (rateLimit) are not modelled", unsupported: true},
	{name: "return-matchreturnargs", skip: "return probes (matchReturnArgs and return values) are not modelled", unsupported: false},
	{name: "selector-order-first-match"},
	{name: "selector-order-late-kill"},
	{name: "selectors-none-match"},
	{name: "sigkill-post-order"},
	{name: "signal-argsig"},
	{name: "sock-addr-port", skip: "socket and network argument types are not modelled", unsupported: false},
	{name: "symlink-observe"},
	{name: "sys_clock_settime"},
	{name: "sys_mount"},
	{name: "sys_ptrace"},
	{name: "sys_setuid"},
	{name: "tcp-connect", skip: "socket and network argument types are not modelled", unsupported: false},
	{name: "tcp-connect-only-local-addrs-adapted", skip: "socket and network argument types are not modelled", unsupported: false},
	{name: "tcp-connect-with-selectors", skip: "socket and network argument types are not modelled", unsupported: false},
	{name: "write", skip: "char_buf arguments and return probes are not modelled", unsupported: true},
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

	var agree, covered, skipped int
	for _, c := range oracleCases {
		t.Run(c.name, func(t *testing.T) {
			dir := filepath.Join(corpus, c.name)
			if c.skip != "" {
				skipped++
				if c.unsupported {
					if err := encodeAll(t, dir); !errors.Is(err, ErrUnsupported) {
						t.Errorf("listed as unsupported (%s), but encoding gives %v", c.skip, err)
					}
				}
				t.Skip(c.skip)
			}
			n, p := oracleCase(t, dir)
			covered++
			agree += n
			t.Logf("%d calls agree, %d of them posted", n, p)
		})
	}
	t.Logf("%d cases agree on %d calls, %d skipped", covered, agree, skipped)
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

func parse(t *testing.T, dir string) *tracingpolicy.Policy {
	t.Helper()
	ps, err := tracingpolicy.ParseFile(filepath.Join(dir, "policy.yaml"), tracingpolicy.ParseOptions{Release: tracingpolicy.ReleaseLatest})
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

// oracleCase runs the calls of a case through the programs of every hook and
// compares each outcome with the verdict of the evaluator for that hook. It
// returns the number of (call, hook) pairs that agree.
func oracleCase(t *testing.T, dir string) (agree, posted int) {
	t.Helper()
	pol := parse(t, dir)
	hooks := pol.Hooks()
	machines := make([]*Machine, len(hooks))
	for i, h := range hooks {
		enc, err := Encode(h)
		if err != nil {
			t.Fatalf("hook %d: %v", i, err)
		}
		enc.Mode = PolicyMode(pol)
		machines[i] = machine(t)
		if err := machines[i].Load(enc); err != nil {
			t.Fatalf("hook %d: %v", i, err)
		}
	}
	// Every hook has its own maps when the agent runs without kprobe multi.
	// With it, the hooks share the matchBinaries of a selector, which the
	// machines of the hooks do not; that only works while the hooks agree.
	multi := !agentArg(t, dir, "--disable-kprobe-multi")
	if multi && !sameBinaries(hooks) {
		t.Fatal("the case runs with kprobe multi and its hooks differ in matchBinaries, which they share there")
	}
	ev, err := tracingpolicy.NewEvaluatorOptions(pol, tracingpolicy.EvalOptions{NoKprobeMulti: !multi})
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
			want, got, err := compare(ev, machines[i], h, c)
			switch {
			case err != nil:
				t.Errorf("%s: hook %d: %v", c.where, i, err)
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
	return agree, posted
}

func fmtArgs(args []rawArg) string {
	var s []string
	for _, a := range args {
		switch a.kind {
		case rawNum:
			s = append(s, fmt.Sprint(int64(a.n))) //nolint:gosec // register image.
		default:
			s = append(s, fmt.Sprintf("%q", a.s))
		}
	}
	return " (" + strings.Join(s, ", ") + ")"
}

// compare runs call c in the programs of a hook and asks the evaluator about
// it.
func compare(ev *tracingpolicy.Evaluator, m *Machine, h *tracingpolicy.Hook, c scenarioCall) (want, got result, err error) {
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
	out, err := m.Run(callOf(h, c))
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
}

func (r result) String() string {
	var s []string
	if r.posted {
		s = append(s, "posted "+r.action)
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
	if n := len(o.Signals); n > 0 {
		r.signal = o.Signals[n-1]
	}
	if n := len(o.Overrides); n > 0 {
		r.override = o.Overrides[n-1]
	}
	return r
}

func verdictOf(v *tracingpolicy.Verdict) result {
	var r result
	if v.Posted {
		r.posted = true
		r.action = string(v.Action)
		if r.action == "" {
			r.action = string(tracingpolicy.ActionPost)
		}
	}
	r.signal = int64(v.Signal)
	if v.Override {
		r.override = int64(v.Errno)
	}
	return r
}

// eventOf is call c as the evaluator sees it at hook h.
func eventOf(h *tracingpolicy.Hook, c scenarioCall) (*tracingpolicy.Event, error) {
	e := &tracingpolicy.Event{
		Kind:     tracingpolicy.EventKprobe,
		Function: c.fn,
		Process:  c.proc,
		Parent:   c.parent,
	}
	if h.Syscall {
		e.Function = "__x64_" + c.fn
	}
	for _, a := range h.Args {
		if int(a.Index) >= len(c.args) {
			return nil, fmt.Errorf("the call has no argument %d", a.Index)
		}
		r := c.args[int(a.Index)]
		var v tracingpolicy.Value
		switch a.Type {
		case "int":
			v = tracingpolicy.Value{Kind: tracingpolicy.ValueInt, Type: a.Type, Int: int64(int32(r.n))} //nolint:gosec // an int argument is 32 bits.
		case "string":
			v = tracingpolicy.Value{Kind: tracingpolicy.ValueString, Type: a.Type, Str: r.s}
		case "file", "path":
			v = tracingpolicy.Value{Kind: tracingpolicy.ValuePath, Type: a.Type, Str: r.s, Permission: "-rw-r--r--"}
		default:
			return nil, fmt.Errorf("argument type %q", a.Type)
		}
		e.Args = append(e.Args, v)
	}
	return e, nil
}

// callOf is call c as the machine of hook h sees it.
func callOf(h *tracingpolicy.Hook, c scenarioCall) Call {
	p := c.proc
	out := Call{
		Process: Process{PID: p.PID, TGID: p.PID, UID: p.UID, Binary: p.Binary, Comm: commOf(p.Binary)},
		Syscall: h.Syscall,
	}
	if c.parent != nil {
		out.Process.PPID = c.parent.PID
	}
	out.Process.NSPID = p.NSPID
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
func checkArgs(h *tracingpolicy.Hook, c scenarioCall, b []byte) error {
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
		case "int":
			v, err := word()
			if err != nil {
				return err
			}
			if int32(v) != int32(r.n) { //nolint:gosec // an int argument is 32 bits.
				return fmt.Errorf("argument %d is %d in the event, %d in the call", a.Index, int32(v), int32(r.n)) //nolint:gosec // as above.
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
func inums(ns map[string]tracingpolicy.Namespace) map[string]uint32 {
	if ns == nil {
		return nil
	}
	out := map[string]uint32{}
	for k, v := range ns {
		out[k] = v.Inum
	}
	return out
}

func capsOf(c tracingpolicy.Capabilities) Capabilities {
	mask := func(names []string) uint64 {
		m, err := CapabilityMask(names)
		if err != nil {
			panic(err)
		}
		return m
	}
	return Capabilities{Permitted: mask(c.Permitted), Effective: mask(c.Effective), Inheritable: mask(c.Inheritable)}
}

// sameBinaries reports whether the selectors of the same position in every
// hook have the same matchBinaries.
func sameBinaries(hooks []*tracingpolicy.Hook) bool {
	key := func(s *tracingpolicy.Selector) string {
		var k string
		for _, b := range append(slices.Clone(s.MatchBinaries), s.MatchParentBinaries...) {
			k += fmt.Sprintf("%s %q %v;", b.Operator, b.Values, b.FollowChildren)
		}
		return k
	}
	for _, h := range hooks {
		for i, s := range h.Selectors {
			if i < len(hooks[0].Selectors) && key(s) != key(hooks[0].Selectors[i]) {
				return false
			}
		}
	}
	return true
}
