package tetragondiff

import (
	"encoding/binary"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/internal/harness/kernelbtf"
	"github.com/tehmaze/bpf/internal/harness/tetragonvm/bpfpolicy"
	"github.com/tehmaze/bpf/internal/tetragonobj"
	"github.com/tehmaze/bpf/tetragon"
)

func TestMultiObjects(t *testing.T) {
	for _, tc := range []struct {
		kernel     bpf.KernelVersion
		entry, ret string
		why        string
	}{
		{bpf.KernelVersion{Major: 5, Minor: 4}, "", "", "5.18"},
		{bpf.KernelVersion{Major: 5, Minor: 10}, "", "", "5.18"},
		{bpf.KernelVersion{Major: 5, Minor: 15}, "", "", "5.18"},
		{bpf.KernelVersion{Major: 5, Minor: 18}, "bpf_multi_kprobe_v511.o", "bpf_multi_retkprobe_v511.o", ""},
		{bpf.KernelVersion{Major: 6, Minor: 0}, "bpf_multi_kprobe_v511.o", "bpf_multi_retkprobe_v511.o", ""},
		{bpf.KernelVersion{Major: 6, Minor: 1}, "bpf_multi_kprobe_v61.o", "bpf_multi_retkprobe_v61.o", ""},
		{bpf.KernelVersion{Major: 7, Minor: 3}, "bpf_multi_kprobe_v61.o", "bpf_multi_retkprobe_v61.o", ""},
	} {
		entry, ret, ok, why := MultiObjects(tc.kernel)
		if ok != (tc.entry != "") || entry != tc.entry || ret != tc.ret {
			t.Errorf("%d.%d: objects %q %q (ok %v), want %q %q", tc.kernel.Major, tc.kernel.Minor, entry, ret, ok, tc.entry, tc.ret)
		}
		if !strings.Contains(why, tc.why) {
			t.Errorf("%d.%d: the reason %q lacks %q", tc.kernel.Major, tc.kernel.Minor, why, tc.why)
		}
	}
}

func TestMultiUse(t *testing.T) {
	for _, tc := range []struct {
		name string
		use  bool
		why  string
	}{
		{"openat_write", true, ""},
		{"matchbinaries-in-notin-mixed", true, ""},
		{"matchbinaries-mixed-operators", true, ""},
		{"followchildren", true, ""},
		{"sock-multi-shared-maps", true, ""},
		{"filename_monitoring-adapted", true, ""},
		{"filename_monitoring_filtered-adapted", true, ""},
		{"return-matchreturnargs", false, "--disable-kprobe-multi"},
		{"matchargs-string", false, "--disable-kprobe-multi"},
		{"sock-addr-port", false, "--disable-kprobe-multi"},
		{"uprobe-observe", false, "not a kprobe"},
		{"lsm-observe", false, "not a kprobe"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := LoadPlan(CorpusDir(), tc.name)
			if err != nil {
				t.Fatal(err)
			}
			use, why := p.MultiUse()
			if use != tc.use || !strings.Contains(why, tc.why) {
				t.Errorf("use %v (%q), want %v (%q)", use, why, tc.use, tc.why)
			}
		})
	}
	t.Run("the same function twice", func(t *testing.T) {
		h := &tetragon.Hook{Kind: tetragon.HookKprobe, Call: "sys_unlink", Syscall: true}
		use, why := (&Plan{Hooks: []*tetragon.Hook{h, h}}).MultiUse()
		if use || !strings.Contains(why, "sys_unlink") {
			t.Errorf("use %v (%q), want a refusal that names the function", use, why)
		}
	})
}

// multiPosts is what the recorded run of the agent shows for each case: the
// hooks that posted an event for each step. Steps that the plan cannot make
// are left out.
var multiPosts = map[string]map[string][]int{
	"openat_write": {
		"openat-create-wronly":  {0},
		"openat-rdonly":         nil,
		"openat-wronly-missing": nil,
		"openat-wronly-again":   {0},
	},
	// The hook on sys_unlink is In /usr/bin/tvw and the one on sys_open NotIn
	// it. The first binary is silent for unlink all the same: the hooks share
	// the matchBinaries maps, and the later hook's list for the selector
	// replaces the earlier one's.
	"matchbinaries-in-notin-mixed": {
		"unlink-first-binary":  nil,
		"unlink-second-binary": {0},
		"unlink-third-binary":  {0},
		"open-first-binary":    nil,
		"open-second-binary":   {1},
		"open-third-binary":    {1},
	},
	"matchbinaries-mixed-operators": {
		"unlink-first-binary":   {0},
		"unlink-second-binary":  {0},
		"unlink-third-binary":   nil,
		"open-first-binary":     {1},
		"open-second-binary":    {1},
		"open-third-binary":     nil,
		"link-first-binary":     {2},
		"link-second-binary":    {2},
		"link-third-binary":     nil,
		"symlink-first-binary":  {3},
		"symlink-second-binary": {3},
		"symlink-third-binary":  nil,
	},
}

func init() {
	// The recorded run shows the first binary posting for its own unlink and
	// link, and nothing else: no step that execs another binary posts. The
	// second hook has no followChildren and the hooks share the options of
	// selector 0, so the recording does not show a section that follows.
	multiPosts["followchildren"] = map[string][]int{
		"unlink-first-direct":       {0},
		"link-first-direct":         {1},
		"unlink-second-direct":      nil,
		"unlink-first-execs-second": nil,
		"link-first-execs-second":   nil,
		"unlink-first-execs-third":  nil,
		"unlink-second-execs-third": nil,
	}
	// connect and close are two hooks on one step: the connect hook is DPort
	// 8080 in its first selector and DAddr 127.0.0.1/32 in its second, the close
	// hook DPort 9090 and DAddr 127.0.0.2/32. At close the socket has no remote
	// port, so only the DAddr selector of the close hook can match. The record
	// shows no post for the connect to 127.0.0.1:8080, which the connect hook's
	// DPort selector alone would post: the hooks share their filter maps, which
	// the machine reproduces.
	multiPosts["sock-multi-shared-maps"] = map[string][]int{
		"connect-1-8080": nil,
		"connect-2-8080": {0, 1},
		"connect-1-9090": {0},
		"connect-2-9090": {0, 1},
	}
	// Both hooks return. Only the first is reached: no step calls
	// security_mmap_file, which the second hooks. The record shows one
	// event for each write or read of /etc/passwd; the helper's other file
	// operations, such as the report it writes to its output, do not match.
	multiPosts["filename_monitoring-adapted"] = map[string][]int{
		"write-etc-passwd":             {0},
		"read-etc-passwd":              {0},
		"write-outside-etc":            nil,
		"read-etc-passwd-other-binary": {0},
	}
	multiPosts["filename_monitoring_filtered-adapted"] = map[string][]int{
		"write-etc-passwd": {0},
		"read-etc-passwd":  nil,
		"write-etc-other":  nil,
	}
}

// TestMultiRecordedPosts pins the expectation of each multi case to the
// recorded run: the steps the plan makes, the hooks each reaches, and the
// hooks that posted.
func TestMultiRecordedPosts(t *testing.T) {
	for _, name := range MultiCases {
		t.Run(name, func(t *testing.T) {
			plan, err := LoadPlan(CorpusDir(), name)
			if err != nil {
				t.Fatal(err)
			}
			if !plan.RecordedKnown {
				t.Fatal("the case has no recorded run")
			}
			want := multiPosts[name]
			var made int
			for _, st := range plan.Steps {
				if st.Own {
					// No record: the expectation is the policy's, and the step must
					// reach the hook that posts.
					posts, ok := ownPosts[name][st.Name]
					if !ok {
						t.Errorf("own step %s has no expectation", st.Name)
					}
					reach := plan.HooksFor(st)
					if len(reach) != 1 {
						t.Errorf("own step %s reaches hooks %v, want one", st.Name, reach)
					}
					for _, h := range posts {
						if !slices.Contains(reach, h) {
							t.Errorf("own step %s: hook %d should post but the step does not reach it", st.Name, h)
						}
					}
					continue
				}
				if _, skipped := plan.Skipped[st.Name]; skipped {
					continue
				}
				made++
				posts, ok := want[st.Name]
				if !ok {
					t.Errorf("step %s has no expectation", st.Name)
					continue
				}
				got := plan.RecordedHooks[st.Name]
				if !slices.Equal(got, posts) {
					t.Errorf("step %s: the recorded run posted hooks %v, the expectation says %v", st.Name, got, posts)
				}
				reach := plan.HooksFor(st)
				seen := map[string]bool{}
				for _, i := range reach {
					if fn := normFn(plan.Hooks[i].Call); seen[fn] {
						t.Errorf("step %s reaches two hooks on %s", st.Name, fn)
					} else {
						seen[fn] = true
					}
				}
				if len(reach) == 0 {
					t.Errorf("step %s reaches no hook", st.Name)
				}
				for _, h := range got {
					if !slices.Contains(reach, h) {
						t.Errorf("step %s: hook %d posted in the record but the step does not reach it", st.Name, h)
					}
				}
			}
			if made != len(want) {
				t.Errorf("%d steps are made, the expectation has %d", made, len(want))
			}
		})
	}
}

// encodeHooks encodes the hooks of a plan, in order.
func encodeHooks(t *testing.T, plan *Plan) []*bpfpolicy.Hook {
	t.Helper()
	var encs []*bpfpolicy.Hook
	for i, h := range plan.Hooks {
		enc, err := bpfpolicy.Encode(h)
		if err != nil {
			t.Fatalf("hook %d: %v", i, err)
		}
		enc.Mode = bpfpolicy.PolicyMode(plan.Policy)
		encs = append(encs, enc)
	}
	return encs
}

// TestMultiMachineMatchesRecord loads each multi case in one machine of the
// kprobe-multi objects, as the agent does, fills it hook by hook, and checks
// that the hooks which post for each step are those the recorded run posted
// for. The shared matchBinaries maps make a hook's verdict depend on the other
// hooks, which only this setup shows.
func TestMultiMachineMatchesRecord(t *testing.T) {
	tetragonobj.Require(t)
	dir := tetragonobj.Dir(t)
	kv := bpf.KernelVersion{Major: 6, Minor: 12}
	target := kernelbtf.Spec(t, "6.12")
	entry, _, ok, why := MultiObjects(kv)
	if !ok {
		t.Fatal(why)
	}
	for _, name := range slices.Concat(MultiCases, OwnMultiCases) {
		t.Run(name, func(t *testing.T) {
			plan, err := LoadPlan(CorpusDir(), name)
			if err != nil {
				t.Fatal(err)
			}
			encs := encodeHooks(t, plan)
			m, err := bpfpolicy.NewMultiMachine(filepath.Join(dir, entry), target, len(encs), bpfpolicy.WithHooks(encs...))
			if err != nil {
				t.Fatal(err)
			}
			for i, enc := range encs {
				if err := m.LoadAt(uint32(i), enc); err != nil { //nolint:gosec // a small count
					t.Fatal(err)
				}
			}
			rank := make([]uint32, len(plan.Hooks))
			var nret int
			for i, h := range plan.Hooks {
				if h.Return {
					rank[i] = uint32(nret) //nolint:gosec // a small count
					nret++
				}
			}
			if nret > 0 {
				_, retObject, _, _ := MultiObjects(kv)
				if _, err := bpfpolicy.NewReturnMachine(filepath.Join(dir, retObject), target, nret, m); err != nil {
					t.Fatal(err)
				}
				for i, h := range plan.Hooks {
					if !h.Return {
						continue
					}
					if err := m.LoadReturnAt(rank[i], encs[i]); err != nil {
						t.Fatal(err)
					}
				}
			}
			pid := uint32(1000)
			for _, st := range plan.Steps {
				if _, skipped := plan.Skipped[st.Name]; skipped {
					continue
				}
				pid++
				var got []int
				for _, i := range plan.HooksFor(st) {
					result := plan.Returns[st.Name]
					if !plan.Hooks[i].Syscall {
						result = 0
					}
					call := st.Call(plan.Hooks[i], pid, 0, result)
					call.Hook, call.ReturnHook = uint32(i), rank[i] //nolint:gosec // a small count
					out, err := m.Run(call)
					if err != nil {
						t.Fatalf("%s: hook %d: %v", st.Name, i, err)
					}
					if out.Posted {
						got = append(got, i)
					}
				}
				if st.checksEntry() {
					sets, err := BinarySetsOf(m.Collection.BTF, m.Map("execve_map").Lookup(binary.NativeEndian.AppendUint32(nil, pid)))
					if err != nil {
						t.Fatal(err)
					}
					if sets != ownEntries[st.Name] {
						t.Errorf("%s: the entry of the machine has %+v after the call, the model says %+v", st.Name, sets, ownEntries[st.Name])
					}
				}
				want, from := plan.RecordedHooks[st.Name], "the recorded agent run"
				if st.Own {
					want, from = ownPosts[name][st.Name], "the policy"
				}
				if !slices.Equal(got, want) {
					t.Errorf("%s: the machine posted for hooks %v, %s for %v", st.Name, got, from, want)
				}
			}
		})
	}
}

// TestEventsCarryFuncID checks what the kernel side relies on to tell the
// events of the hooks of a set apart: the event holds the func_id of the config
// of its hook. The configs of two hooks get ids 11 and 12, and the events of
// each hook's call carry its own.
func TestEventsCarryFuncID(t *testing.T) {
	tetragonobj.Require(t)
	dir := tetragonobj.Dir(t)
	kv := bpf.KernelVersion{Major: 6, Minor: 12}
	target := kernelbtf.Spec(t, "6.12")
	entry, _, _, _ := MultiObjects(kv)
	plan, err := LoadPlan(CorpusDir(), "matchbinaries-in-notin-mixed")
	if err != nil {
		t.Fatal(err)
	}
	encs := encodeHooks(t, plan)
	m, err := bpfpolicy.NewMultiMachine(filepath.Join(dir, entry), target, len(encs), bpfpolicy.WithHooks(encs...))
	if err != nil {
		t.Fatal(err)
	}
	for i, enc := range encs {
		if err := m.LoadAt(uint32(i), enc); err != nil { //nolint:gosec // a small count
			t.Fatal(err)
		}
	}
	off, err := fieldSpan(m.Collection.BTF, "event_config", "func_id")
	if err != nil {
		t.Fatal(err)
	}
	cfg := m.Map("config_map")
	for i := range plan.Hooks {
		key := binary.NativeEndian.AppendUint32(nil, uint32(i)) //nolint:gosec // a small count
		v := slices.Clone(cfg.Lookup(key))
		binary.NativeEndian.PutUint32(v[off.off:], uint32(11+i)) //nolint:gosec // a small count
		if err := cfg.Update(key, v, 0); err != nil {
			t.Fatal(err)
		}
	}
	l, err := LayoutOf(m.Collection.BTF)
	if err != nil {
		t.Fatal(err)
	}
	// unlink-second-binary posts for hook 0 and open-second-binary for hook 1.
	for _, tc := range []struct {
		step string
		hook int
	}{{"unlink-second-binary", 0}, {"open-second-binary", 1}} {
		for _, st := range plan.Steps {
			if st.Name != tc.step {
				continue
			}
			call := st.Call(plan.Hooks[tc.hook], 3000, 0, 0)
			call.Hook = uint32(tc.hook) //nolint:gosec // a small count
			out, err := m.Run(call)
			if err != nil {
				t.Fatal(err)
			}
			if len(out.Events) != 1 {
				t.Fatalf("%s: %d events, want 1", tc.step, len(out.Events))
			}
			e, err := l.Decode(out.Events[0])
			if err != nil {
				t.Fatal(err)
			}
			if want := uint64(11 + tc.hook); e.FuncID != want { //nolint:gosec // a small count
				t.Errorf("%s: func_id %d, want %d", tc.step, e.FuncID, want)
			}
		}
	}
}
