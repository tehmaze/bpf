package tetragondiff

import (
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
				if len(reach) != 1 {
					t.Errorf("step %s reaches hooks %v, want one", st.Name, reach)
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
	for _, name := range MultiCases {
		t.Run(name, func(t *testing.T) {
			plan, err := LoadPlan(CorpusDir(), name)
			if err != nil {
				t.Fatal(err)
			}
			m, err := bpfpolicy.NewMultiMachine(filepath.Join(dir, entry), target, len(plan.Hooks))
			if err != nil {
				t.Fatal(err)
			}
			for i, h := range plan.Hooks {
				enc, err := bpfpolicy.Encode(h)
				if err != nil {
					t.Fatal(err)
				}
				enc.Mode = bpfpolicy.PolicyMode(plan.Policy)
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
					enc, err := bpfpolicy.Encode(h)
					if err != nil {
						t.Fatal(err)
					}
					enc.Mode = bpfpolicy.PolicyMode(plan.Policy)
					if err := m.LoadReturnAt(rank[i], enc); err != nil {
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
				if want := plan.RecordedHooks[st.Name]; !slices.Equal(got, want) {
					t.Errorf("%s: the machine posted for hooks %v, the recorded agent run for %v", st.Name, got, want)
				}
			}
		})
	}
}
