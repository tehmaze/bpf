package bpfpolicy

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/internal/tetragonobj"
	"github.com/tehmaze/bpf/seccomp"
	"github.com/tehmaze/bpf/tracingpolicy"
)

// The generic tracepoint object for kernels from 6.1, and the formats of the
// tracepoints of the 6.12 test kernel, as its tracefs reports them.
const (
	tracepointObject = "bpf_generic_tracepoint_v61.o"
	tracefsDir       = "../../../ebpf/ctx/testdata/tracefs/6.12"
)

// tpFormat reads the recorded format of a tracepoint.
func tpFormat(t *testing.T, subsystem, event string) *ctx.Format {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(tracefsDir, subsystem, event, "format"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := ctx.ParseFormat(b)
	if err != nil {
		t.Fatal(err)
	}
	f.Category = subsystem
	return f
}

// tpMachine loads the generic tracepoint object for the tracepoint with
// format f, or skips the test when the objects or the kernel BTF are not
// available.
func tpMachine(t *testing.T, f *ctx.Format) *Machine {
	t.Helper()
	tetragonobj.Require(t)
	spec := tetragonobj.KernelBTF(t, "6.12")
	if spec == nil {
		t.Skip("no 6.12 kernel BTF in the cache")
	}
	m, err := NewTracepointMachine(filepath.Join(tetragonobj.Dir(t), tracepointObject), spec, f)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// tpCall is one firing of a tracepoint: the record, and the process that
// makes it.
type tpCall struct {
	where string

	// hook is the index of the hook the call fires.
	hook   int
	proc   tracingpolicy.Process
	parent *tracingpolicy.Process

	// rec holds the fields of the record by name.
	rec map[string]uint64

	// compat says that the task makes a system call of the 32-bit ABI.
	compat bool
}

// tpSetup is a policy of tracepoint hooks loaded into one machine per hook,
// next to the evaluator of the policy.
type tpSetup struct {
	pol      *tracingpolicy.Policy
	hooks    []*tracingpolicy.Hook
	formats  []*ctx.Format
	encoded  []*Hook
	machines []*Machine
	ev       *tracingpolicy.Evaluator
}

func newTPSetup(t *testing.T, pol *tracingpolicy.Policy) *tpSetup {
	t.Helper()
	s := &tpSetup{pol: pol, hooks: pol.Hooks()}
	for i, h := range s.hooks {
		f := tpFormat(t, h.Subsystem, h.Event)
		enc, err := EncodeTracepoint(pol, h, f)
		if err != nil {
			t.Fatalf("hook %d: %v", i, err)
		}
		enc.Mode = PolicyMode(pol)
		m := tpMachine(t, f)
		if err := m.Load(enc); err != nil {
			t.Fatalf("hook %d: %v", i, err)
		}
		s.formats, s.encoded, s.machines = append(s.formats, f), append(s.encoded, enc), append(s.machines, m)
	}
	ev, err := tracingpolicy.NewEvaluatorOptions(pol, tracingpolicy.EvalOptions{})
	if err != nil {
		t.Fatal(err)
	}
	s.ev = ev
	return s
}

// compare runs call c in the programs of hook i and asks the evaluator about
// it.
func (s *tpSetup) compare(i int, c tpCall) (want, got result, err error) {
	h, f, enc := s.hooks[i], s.formats[i], s.encoded[i]
	e := &tracingpolicy.Event{
		Kind:      tracingpolicy.EventTracepoint,
		Subsystem: h.Subsystem,
		Event:     h.Event,
		Process:   c.proc,
		Parent:    c.parent,
	}
	for j, a := range enc.Args {
		v, err := tpValue(a.Type, f.Fields[a.Index], c)
		if err != nil {
			return want, got, fmt.Errorf("argument %d: %w", j, err)
		}
		e.Args = append(e.Args, v)
	}
	vs, err := s.ev.EvaluateAll(e)
	if err != nil {
		return want, got, err
	}
	for _, v := range vs {
		if v.Hook != nil && v.Hook.Kind == tracingpolicy.HookTracepoint && v.Hook.Index == h.Index {
			want = verdictOf(v)
		}
	}
	call := callOf(h, scenarioCall{proc: c.proc, parent: c.parent})
	call.Fields, call.Process.Compat = c.rec, c.compat
	out, err := s.machines[i].Run(call)
	if err != nil {
		return want, got, err
	}
	if out.Posted {
		if err := checkTPArgs(enc, f, c, out.Args); err != nil {
			return want, got, err
		}
	}
	return want, outcomeOf(out), nil
}

// fieldValue is the value of a field of the record of c as the programs read
// it: the bits of the field, which the record keeps in its size.
func fieldValue(f ctx.FormatField, c tpCall) uint64 {
	v := c.rec[f.Name]
	if f.Size < 8 {
		v &= 1<<(8*f.Size) - 1
	}
	return v
}

// tpValue is the argument of type ty that field f of the record of c holds,
// as the export of an event shows it: a syscall64 argument names its ABI, and
// the identifier has no bit for the 32-bit ABIs.
func tpValue(ty int32, f ctx.FormatField, c tpCall) (tracingpolicy.Value, error) {
	raw := fieldValue(f, c)
	switch ty {
	case typeInt, typeS32:
		return tracingpolicy.Value{Kind: tracingpolicy.ValueInt, Type: "int", Int: int64(int32(raw))}, nil //nolint:gosec // 32 bits.
	case typeU32:
		return tracingpolicy.Value{Kind: tracingpolicy.ValueUint, Type: "uint", Uint: uint64(uint32(raw))}, nil //nolint:gosec // 32 bits.
	case typeS64:
		return tracingpolicy.Value{Kind: tracingpolicy.ValueInt, Type: "long", Int: int64(raw)}, nil //nolint:gosec // register image.
	case typeU64:
		return tracingpolicy.Value{Kind: tracingpolicy.ValueUint, Type: "size", Uint: raw}, nil
	case typeSyscall:
		abi := "x64"
		if c.compat {
			abi = "i386"
		}
		return tracingpolicy.Value{Kind: tracingpolicy.ValueUint, Type: "syscall_id", Uint: raw, Str: abi}, nil
	}
	return tracingpolicy.Value{}, fmt.Errorf("type %d", ty)
}

// checkTPArgs compares the arguments in a posted event with the record: each
// starts with a status word, zero when it could be read, then comes the
// number, 4 or 8 bytes wide.
func checkTPArgs(enc *Hook, f *ctx.Format, c tpCall, b []byte) error {
	for i, a := range enc.Args {
		if len(b) < 4 {
			return fmt.Errorf("the event has %d bytes left of its arguments", len(b))
		}
		if status := binary.LittleEndian.Uint32(b); status != 0 {
			return fmt.Errorf("argument %d is not readable (status %#x)", i, status)
		}
		b = b[4:]
		want := fieldValue(f.Fields[a.Index], c)
		var got uint64
		switch nt := numTypes[a.Type]; nt.bits {
		case 32:
			if len(b) < 4 {
				return fmt.Errorf("argument %d: %d bytes", i, len(b))
			}
			got, want, b = uint64(binary.LittleEndian.Uint32(b)), want&0xffffffff, b[4:]
		default:
			if len(b) < 8 {
				return fmt.Errorf("argument %d: %d bytes", i, len(b))
			}
			got, b = binary.LittleEndian.Uint64(b), b[8:]
			if a.Type == typeSyscall && c.compat {
				want |= is32Bit
			}
		}
		if got != want {
			return fmt.Errorf("argument %d is %#x in the event, %#x in the record", i, got, want)
		}
	}
	return nil
}

// tpNumbers are the numbers of the filters of the hook, and the ones next to
// them, which a record is tried with.
func tpNumbers(pol *tracingpolicy.Policy, h *tracingpolicy.Hook) []uint64 {
	var out []uint64
	add := func(s string) {
		if n, err := strconv.ParseInt(s, 0, 64); err == nil {
			out = append(out, uint64(n-1), uint64(n), uint64(n+1)) //nolint:gosec // register image.
		} else if n, err := strconv.ParseUint(s, 0, 64); err == nil {
			out = append(out, n-1, n, n+1)
		}
	}
	for _, s := range h.Selectors {
		for _, f := range s.MatchArgs {
			for _, v := range f.Values {
				if name, ok := strings.CutPrefix(v, "list:"); ok {
					if l := pol.List(name); l != nil {
						for _, e := range l.Values {
							// The numbers of the system call in each ABI.
							e = strings.TrimPrefix(e[strings.LastIndexByte(e, '/')+1:], "__x64_")
							e = strings.TrimPrefix(strings.TrimPrefix(e, "__ia32_"), "sys_")
							for _, a := range []seccomp.Arch{seccomp.ArchX86_64, seccomp.ArchI386} {
								if nr, ok := seccomp.DefaultSyscalls().Number(a, e); ok {
									out = append(out, uint64(nr)) //nolint:gosec // a system call number.
								}
							}
						}
					}
					continue
				}
				lo, hi, _ := strings.Cut(v, ":")
				add(lo)
				add(hi)
			}
		}
	}
	return out
}

// tpVariants are the calls that differ from the base calls in what the
// filters look at: the processes, the values of the fields the hook reads, and
// the ABI.
func tpVariants(pol *tracingpolicy.Policy, h *tracingpolicy.Hook, enc *Hook, f *ctx.Format, base []tpCall) []tpCall {
	// The values a field takes: round numbers, the edges of the sizes, and
	// the numbers of the filters.
	values := []uint64{0, 1, 2, 3, 5, 10, 64, 100, 1 << 31, 1<<31 - 1, 1 << 32, 1<<32 + 1, 1<<63 - 1, 1 << 63}
	values = append(values, ^uint64(0), ^uint64(0)-1, ^uint64(99), ^uint64(1))
	values = append(values, tpNumbers(pol, h)...)
	slices.Sort(values)
	values = slices.Compact(values)

	// The processes: those of the base calls, and a binary no filter names.
	var procs []tpCall
	for _, c := range base {
		if !slices.ContainsFunc(procs, func(p tpCall) bool { return p.proc.Binary == c.proc.Binary }) {
			procs = append(procs, c)
		}
	}
	if len(procs) == 0 {
		return nil
	}
	other := procs[0]
	other.proc.PID, other.proc.TID, other.proc.Binary = 90, 90, "/usr/bin/other"
	procs = append(procs, other)

	// The fields the hook reads vary one at a time against the base value of
	// the others, and all together when there are one or two.
	names := make([]string, len(enc.Args))
	for i, a := range enc.Args {
		names[i] = f.Fields[a.Index].Name
	}
	var combos [][]uint64
	switch len(names) {
	case 0:
		combos = [][]uint64{nil}
	case 1:
		for _, v := range values {
			if enc.Args[0].Type == typeSyscall && v >= 1<<31 {
				// The kernel has no system call numbers that large.
				continue
			}
			combos = append(combos, []uint64{v})
		}
	default:
		small := []uint64{0, 1, 5, 64, 1 << 31, ^uint64(0)}
		small = append(small, tpNumbers(pol, h)...)
		slices.Sort(small)
		small = slices.Compact(small)
		for _, a := range small {
			for _, b := range small {
				if enc.Args[0].Type == typeSyscall && a >= 1<<31 || enc.Args[1].Type == typeSyscall && b >= 1<<31 {
					continue
				}
				combo := make([]uint64, len(names))
				combo[0], combo[1] = a, b
				combos = append(combos, combo)
			}
		}
	}
	var out []tpCall
	for _, p := range procs {
		for _, combo := range combos {
			for _, compat := range []bool{false, true} {
				c := p
				c.rec, c.compat = maps0(p.rec), compat
				for i, v := range combo {
					c.rec[names[i]] = v
				}
				c.where = fmt.Sprintf("%s (%v compat=%v)", p.where, combo, compat)
				out = append(out, c)
			}
		}
	}
	return out
}

func maps0(m map[string]uint64) map[string]uint64 {
	out := map[string]uint64{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

// runTP compares every call with the programs of every hook and returns the
// number of calls that agree, how many calls the programs posted, and how many
// differ in a way that is known. With gap set, the calls of tpGap may differ, and some must: the evaluator is
// known to disagree there, and a test that finds it agreeing asks for the
// exception to go.
func runTP(t *testing.T, s *tpSetup, calls []tpCall, gap bool) (agree, posted, differ int) {
	t.Helper()
	gaps := map[string]int{}
	for _, c := range calls {
		i := c.hook
		want, got, err := s.compare(i, c)
		if got.posted {
			posted++
		}
		switch {
		case err != nil:
			t.Errorf("%s: hook %d: %v", c.where, i, err)
		case want == got:
			agree++
		case gap && tpGap(s, i, c) != "":
			gaps[tpGap(s, i, c)]++
		default:
			t.Errorf("%s: %s hook %d: programs %s, evaluator %s", c.where, c.proc.Binary, i, got, want)
		}
	}
	for _, n := range gaps {
		differ += n
	}
	for reason, n := range gaps {
		t.Logf("%d calls differ, known: %s", n, reason)
	}
	if gap && len(gaps) == 0 {
		t.Error("the evaluator agrees on every call of a policy listed with a known disagreement: drop the exception")
	}
	return agree, posted, differ
}

// tpGap says why the evaluator is known to disagree with the programs about
// call c at hook i, or "" for a call it must agree on.
//
// A system call of the 32-bit ABI has bit 31 set in the identifier the
// programs match, and the lists of the policy name the default ABI unless an
// entry says another. The evaluator drops the bit of the identifier in the
// numeric filters on a syscall64 argument, and takes the name of a list entry
// without ABI to be a system call of any ABI.
//
// An argument without a type that holds a 64-bit signed number is exported as
// long_arg, a type that the automatic typing of the evaluator has no filters
// for.
func tpGap(s *tpSetup, i int, c tpCall) string {
	h, enc := s.hooks[i], s.encoded[i]
	for j, a := range enc.Args {
		if a.Type == typeSyscall && c.compat {
			return "a call of the 32-bit ABI: the evaluator drops bit 31 of the identifier and takes list names for any ABI"
		}
		if t := h.Args[j].Type; a.Type == typeS64 && (t == "" || t == "auto") {
			return "an untyped 64-bit signed argument: long_arg has no automatic type in the evaluator"
		}
	}
	return ""
}

// oracleTracepoint is oracleCase for a recorded case with tracepoint hooks:
// it runs the events the agent posted and the system calls of the steps it
// did not post, and the variants of both, through the programs.
func oracleTracepoint(t *testing.T, dir string) (agree, posted int) {
	t.Helper()
	pol := parse(t, dir)
	s := newTPSetup(t, pol)
	set := readExport(t, dir)

	var calls []tpCall
	// The tracepoint events the agent posted.
	for _, e := range set.Events {
		if e.Kind != tracingpolicy.EventTracepoint || e.Observed == nil || e.Observed.PolicyName != pol.Name {
			continue
		}
		for i, h := range s.hooks {
			if h.Subsystem != e.Subsystem || h.Event != e.Event || len(e.Args) != len(s.encoded[i].Args) {
				continue
			}
			c := tpCall{where: e.Pos.String(), hook: i, proc: e.Process, parent: e.Parent, rec: map[string]uint64{}}
			for j, a := range s.encoded[i].Args {
				v := e.Args[j]
				c.rec[s.formats[i].Fields[a.Index].Name] = uint64(v.Int) + v.Uint //nolint:gosec // register image.
				c.compat = c.compat || v.Str == "i386" || v.Str == "arm32"
			}
			calls = append(calls, c)
		}
	}
	// The system calls the steps made, posted or not. The hook of the
	// raw_syscalls tracepoint fires for each of them.
	for _, sc := range callsOf(t, dir, pol, set) {
		nr, ok := seccomp.DefaultSyscalls().Number(seccomp.ArchX86_64, strings.TrimPrefix(sc.fn, "sys_"))
		if !ok || !sc.syscall {
			continue
		}
		for i, f := range s.formats {
			if slices.ContainsFunc(f.Fields, func(ff ctx.FormatField) bool { return ff.Name == "id" }) {
				calls = append(calls, tpCall{where: sc.where + " " + sc.fn, hook: i, proc: sc.proc, parent: sc.parent, rec: map[string]uint64{"id": uint64(nr)}}) //nolint:gosec // a system call number.
			}
		}
	}
	if len(calls) == 0 {
		t.Fatal("the case has no call")
	}
	base := calls
	for i, h := range s.hooks {
		var mine []tpCall
		for _, c := range base {
			if c.hook == i {
				mine = append(mine, c)
			}
		}
		for _, c := range tpVariants(pol, h, s.encoded[i], s.formats[i], mine) {
			c.hook = i
			calls = append(calls, c)
		}
	}
	agree, posted, _ = runTP(t, s, calls, true)
	return agree, posted
}
