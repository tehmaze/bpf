package tetragondiff

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/internal/harness/kernelbtf"
	"github.com/tehmaze/bpf/internal/harness/tetragonvm/bpfpolicy"
	"github.com/tehmaze/bpf/internal/tetragonobj"
)

// TestLSMObjectsByKernel pins the object family of the LSM sensor: the plain
// objects from 5.7, where BPF LSM begins, to 5.10, and none before.
func TestLSMObjectsByKernel(t *testing.T) {
	for _, tc := range []struct {
		k    bpf.KernelVersion
		core string
		why  string
	}{
		{bpf.KernelVersion{Major: 5, Minor: 4}, "", "Linux 5.7"},
		{bpf.KernelVersion{Major: 5, Minor: 6}, "", "Linux 5.7"},
		{bpf.KernelVersion{Major: 5, Minor: 7}, "bpf_generic_lsm_core.o", ""},
		{bpf.KernelVersion{Major: 5, Minor: 10}, "bpf_generic_lsm_core.o", ""},
		{bpf.KernelVersion{Major: 5, Minor: 11}, "bpf_generic_lsm_core_v511.o", ""},
	} {
		core, out, ok, why := LSMObjects(tc.k)
		if core != tc.core || ok != (tc.core != "") {
			t.Errorf("%v: objects %q %q, ok %v", tc.k, core, out, ok)
		}
		if tc.why != "" && !strings.Contains(why, tc.why) {
			t.Errorf("%v: reason %q lacks %q", tc.k, why, tc.why)
		}
	}
}

// TestPlainLSMMachine loads the plain LSM objects, as the agent does on 5.10,
// in the machine for that kernel and checks the posts and the verdict of
// lsm-observe against the recorded run: the open under the watched prefix
// posts an event and every open is allowed, which the machine reports as the
// answer 0 of the hook.
func TestPlainLSMMachine(t *testing.T) {
	tetragonobj.Require(t)
	dir := tetragonobj.Dir(t)
	kv := bpf.KernelVersion{Major: 5, Minor: 10}
	target := kernelbtf.Spec(t, "5.10")
	core, output, ok, why := LSMObjects(kv)
	if !ok {
		t.Fatal(why)
	}
	plan, err := LoadPlan(CorpusDir(), "lsm-observe")
	if err != nil {
		t.Fatal(err)
	}
	h := plan.Hooks[0]
	enc, err := bpfpolicy.Encode(h)
	if err != nil {
		t.Fatal(err)
	}
	enc.Mode = bpfpolicy.PolicyMode(plan.Policy)
	paths := []string{filepath.Join(dir, core), filepath.Join(dir, output)}
	rw, err := LegacyRewrite(target, kv, paths...)
	if err != nil {
		t.Fatal(err)
	}
	m, err := bpfpolicy.NewLSMMachine(paths[0], paths[1], target, h.Call, bpfpolicy.WithKernel(kv), bpfpolicy.WithInstructions(rw), bpfpolicy.WithHooks(enc))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.LoadAt(0, enc); err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"open-watched": true, "open-other": false}
	pid := uint32(4000)
	for _, st := range plan.Steps {
		pid++
		out, err := m.Run(st.Call(h, pid, 0, 0))
		if err != nil {
			t.Fatalf("%s: %v", st.Name, err)
		}
		if out.Posted != want[st.Name] || out.Posted != plan.Recorded[st.Name] {
			t.Errorf("%s: the machine posted %v, the expectation %v, the recorded run %v", st.Name, out.Posted, want[st.Name], plan.Recorded[st.Name])
		}
		if out.Return != 0 {
			t.Errorf("%s: the hook answered %d, an observing policy allows the open", st.Name, int32(out.Return)) //nolint:gosec // 32-bit answer
		}
	}
}
