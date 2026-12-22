package tetragondiff

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/object"
	"github.com/tehmaze/bpf/internal/harness/kernelbtf"
	"github.com/tehmaze/bpf/internal/harness/tetragonvm/bpfpolicy"
	"github.com/tehmaze/bpf/internal/tetragonobj"
)

// machineOf loads the hook of a plan in a machine, with a return machine when
// the hook has a return probe. It skips the test without the objects.
func machineOf(t *testing.T, plan *Plan, idx int) *bpfpolicy.Machine {
	t.Helper()
	tetragonobj.Require(t)
	dir := tetragonobj.Dir(t)
	target := kernelbtf.Spec(t, "6.12")
	entry, ret := ObjectNames(bpf.KernelVersion{Major: 6, Minor: 12})
	h := plan.Hooks[idx]
	enc, err := bpfpolicy.Encode(h)
	if err != nil {
		t.Fatal(err)
	}
	enc.Mode = bpfpolicy.PolicyMode(plan.Policy)
	m, err := bpfpolicy.NewMachine(filepath.Join(dir, entry), target, bpfpolicy.WithHooks(enc))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.LoadAt(0, enc); err != nil {
		t.Fatal(err)
	}
	if h.Return {
		if _, err := bpfpolicy.NewReturnMachine(filepath.Join(dir, ret), target, 1, m); err != nil {
			t.Fatal(err)
		}
		if err := m.LoadReturnAt(0, enc); err != nil {
			t.Fatal(err)
		}
	}
	return m
}

// TestDecodeMachineEvents finds the action and the arguments in the events
// that the machine produced for the steps of openat_write, with the offsets of
// the BTF of the object, and checks them against what the machine reports.
func TestDecodeMachineEvents(t *testing.T) {
	plan, err := LoadPlan(CorpusDir(), "openat_write")
	if err != nil {
		t.Fatal(err)
	}
	m := machineOf(t, plan, 0)
	l, err := LayoutOf(m.Collection.BTF)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range l.header {
		if s.len <= 0 || s.off+s.len > l.args.off {
			t.Errorf("the masked field %s at %d+%d is not in the header of %d bytes", s.path, s.off, s.len, l.args.off)
		}
	}
	if len(l.header) != len(HeaderMask) {
		t.Errorf("%d masked fields, want %d", len(l.header), len(HeaderMask))
	}

	const pid = 31337
	var posted int
	for _, st := range plan.Steps {
		call := st.Call(plan.Hooks[0], pid, 0, ReturnRegister(3, 0))
		out, err := m.Run(call)
		if err != nil {
			t.Fatalf("%s: %v", st.Name, err)
		}
		if got, want := plan.Recorded[st.Name], out.Posted; got != want {
			t.Errorf("%s: the machine posted %v, the recorded agent run %v", st.Name, want, got)
		}
		if !out.Posted {
			continue
		}
		posted++
		if len(out.Events) != 2 {
			t.Fatalf("%s: %d events for a hook with a return probe, want 2", st.Name, len(out.Events))
		}
		for i, rec := range out.Events {
			e, err := l.Decode(rec)
			if err != nil {
				t.Fatal(err)
			}
			if e.PID != pid {
				t.Errorf("%s: event %d is of process %d, want %d", st.Name, i, e.PID, pid)
			}
		}
		e, err := l.Decode(out.Events[0])
		if err != nil {
			t.Fatal(err)
		}
		if e.Action != out.Action || !slices.Equal(e.Args, out.Args) {
			t.Errorf("%s: the event has action %d and %d bytes of arguments, the machine reports %d and %d", st.Name, e.Action, len(e.Args), out.Action, len(out.Args))
		}
		// The path of the call is in the arguments the event holds.
		if !strings.Contains(string(e.Args), "/etc/passwd") {
			t.Errorf("%s: the arguments do not hold the path: %q", st.Name, e.Args)
		}

		// The header differs where it is not masked.
		hdr := slices.Clone(out.Events[0][:l.args.off])
		other := slices.Clone(hdr)
		other[l.header[0].off] ^= 0xff // common.ktime: masked
		if d := l.HeaderDiff(hdr, other); d != "" {
			t.Errorf("%s: a masked field shows in the header diff:\n%s", st.Name, d)
		}
		other = slices.Clone(hdr)
		other[l.size.off] ^= 0xff // common.size: not masked
		if d := l.HeaderDiff(hdr, other); !strings.Contains(d, "offset 4") {
			t.Errorf("%s: a changed size is not in the header diff: %q", st.Name, d)
		}
	}
	if posted != 2 {
		t.Errorf("the machine posted for %d steps, want 2", posted)
	}
}

// TestTemplates checks that the template of every map of maps in the objects
// is one the kernel creates: sizes in range, at least one entry, flags that
// are valid for the type.
func TestTemplates(t *testing.T) {
	tetragonobj.Require(t)
	dir := tetragonobj.Dir(t)
	target := kernelbtf.Spec(t, "6.12")
	entry, ret := ObjectNames(bpf.KernelVersion{Major: 6, Minor: 12})
	for _, name := range []string{entry, ret} {
		coll, err := object.LoadFile(filepath.Join(dir, name), object.WithTargetBTF(target))
		if err != nil {
			t.Fatal(err)
		}
		var n int
		for _, m := range coll.Maps {
			if m.Inner == nil {
				continue
			}
			n++
			key, value, entries, flags, err := Template(m.Inner)
			if err != nil {
				t.Errorf("%s: %s: %v", name, m.Name, err)
				continue
			}
			if testing.Verbose() {
				t.Logf("%s: %s: %v template key %d value %d max_entries %d flags %#x", name, m.Name, m.Inner.Type, key, value, entries, flags)
			}
			if entries < 1 {
				t.Errorf("%s: %s: max_entries %d", name, m.Name, entries)
			}
			if m.Inner.Type != maps.TypeArray && flags&flagInnerMap != 0 {
				t.Errorf("%s: %s: BPF_F_INNER_MAP on a %v", name, m.Name, m.Inner.Type)
			}
		}
		if n == 0 {
			t.Errorf("%s has no map of maps", name)
		}
	}
}

// TestFuncInfo checks the func_info records of every program of the v61
// objects, after the stubs are linked in: one per subprogram, ascending, in
// range, the first at 0, and a record at every call target.
func TestFuncInfo(t *testing.T) {
	tetragonobj.Require(t)
	dir := tetragonobj.Dir(t)
	target := kernelbtf.Spec(t, "6.12")
	entry, ret := ObjectNames(bpf.KernelVersion{Major: 6, Minor: 12})
	for _, name := range []string{entry, ret} {
		coll, err := object.LoadFile(filepath.Join(dir, name), object.WithTargetBTF(target), object.WithFuncs(stubs()))
		if err != nil {
			t.Fatal(err)
		}
		var stubbed int
		for _, p := range coll.Programs {
			if p.Err != nil {
				t.Errorf("%s: %s: %v", name, p.Name, p.Err)
				continue
			}
			fi, err := FuncInfoOf(coll, p)
			if err != nil {
				t.Errorf("%s: %v", name, err)
				continue
			}
			targets := callTargets(p.Instructions)
			if len(fi) != len(targets)+1 {
				t.Errorf("%s: %s: %d records for %d call targets", name, p.Name, len(fi), len(targets))
			}
			have := map[uint32]bool{}
			for i, f := range fi {
				have[f.InsnOff] = true
				if i > 0 && f.InsnOff <= fi[i-1].InsnOff {
					t.Errorf("%s: %s: records are not ascending at %d", name, p.Name, i)
				}
			}
			for _, tg := range targets {
				if !have[tg] {
					t.Errorf("%s: %s: no record at the call target %d", name, p.Name, tg)
				}
			}
			stubbed += len(fi) - len(p.FuncInfo)
		}
		t.Logf("%s: %d stub records added", name, stubbed)
	}
}

// TestDescribeKernel checks the model members against the BTF of kernels
// whose layouts differ: kernel_cap_t before and after 6.3 and mm_struct
// without user_ns.
func TestDescribeKernel(t *testing.T) {
	for _, tc := range []struct {
		version string
		want    []string
		absent  []string
	}{
		{"6.1", []string{"cred has member cap_permitted.cap[0]", "mm_struct has member user_ns"}, []string{"cred has member cap_permitted.val"}},
		{"6.12", []string{"cred has member cap_permitted.val", "mm_struct has member user_ns"}, []string{"cred has member cap_permitted.cap[0]"}},
		{"7.3", []string{"cred has member user_ns"}, []string{"mm_struct has member user_ns"}},
	} {
		spec, err := kernelbtf.Cached(tc.version)
		if err != nil {
			t.Logf("kernel %s: %v", tc.version, err)
			continue
		}
		got := strings.Join(DescribeKernel(spec, nil), "\n")
		for _, w := range tc.want {
			if !strings.Contains(got, "struct "+w) {
				t.Errorf("kernel %s: no %q in\n%s", tc.version, w, got)
			}
		}
		for _, a := range tc.absent {
			if strings.Contains(got, "struct "+a) {
				t.Errorf("kernel %s: unexpected %q in\n%s", tc.version, a, got)
			}
		}
	}
}

// TestKsymResolution says how each ksym of the LSM and uprobe objects
// resolves against the BTF of several kernels. A variable that the kernel
// has resolves to its VAR, and the verifier types it; one it lacks is 0, and
// the program must then not use it. Which of the per-CPU variables the
// objects look for exists depends on the release (pcpu_hot on 6.6 and 6.12,
// __preempt_count and local_interrupt_disable_state on 7.3), and an object
// that checks for one only loads when the loader resolves it where it exists.
func TestKsymResolution(t *testing.T) {
	tetragonobj.Require(t)
	dir := tetragonobj.Dir(t)
	want := map[string]map[string]bool{
		"6.6":  {"pcpu_hot": true, "__preempt_count": false, "local_interrupt_disable_state": false, "nmi_nesting": false},
		"6.12": {"pcpu_hot": true, "__preempt_count": false, "local_interrupt_disable_state": false, "nmi_nesting": false},
		"7.3":  {"pcpu_hot": false, "__preempt_count": true, "local_interrupt_disable_state": true, "nmi_nesting": false},
	}
	for ver, exp := range want {
		t.Run(ver, func(t *testing.T) {
			target := kernelbtf.Spec(t, ver)
			seen := map[string]bool{}
			for _, name := range []string{lsmCoreName, lsmOutputName} {
				c, err := object.LoadFile(filepath.Join(dir, name), object.WithTargetBTF(target), object.WithFuncs(stubs()))
				if err != nil {
					t.Fatal(err)
				}
				for _, e := range c.Externs {
					if e.Kind != ebpf.ExternKsym {
						continue
					}
					id, ok := KsymID(target, e.Name)
					t.Logf("%s: ksym %s (weak %v, typed %v): resolved %v (id %d)", name, e.Name, e.Weak, e.Typed, ok, id)
					seen[e.Name] = ok
				}
			}
			for sym, ok := range exp {
				if got, found := seen[sym]; !found {
					t.Errorf("the LSM objects have no ksym %s", sym)
				} else if got != ok {
					t.Errorf("ksym %s resolves %v, want %v", sym, got, ok)
				}
			}
		})
	}
}

const (
	lsmCoreName   = "bpf_generic_lsm_core_v61.o"
	lsmOutputName = "bpf_generic_lsm_output_v61.o"
)
