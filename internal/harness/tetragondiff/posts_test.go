package tetragondiff

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/internal/harness/kernelbtf"
	"github.com/tehmaze/bpf/internal/harness/tetragonvm/bpfpolicy"
	"github.com/tehmaze/bpf/internal/tetragonobj"
)

// policyPosts are the hooks that post for each step of the cases whose record
// cannot say: the recorded run has the events of the helper's own startup,
// which the differential does not see, mixed in with those of the steps. The
// posts follow from the policy: sys_openat is hooked three times, for a
// return of -2 (ENOENT), a positive return, and a path under /tmp/rr- with a
// negative return, each for /usr/bin/tvw only.
var policyPosts = map[string]map[string][]int{
	"return-matchreturnargs": {
		"openat-missing-rr":           {0, 2},
		"openat-ok-rr":                {1},
		"openat-missing-other":        {0},
		"openat-badfd-relative":       nil,
		"openat-missing-other-binary": nil,
	},
}

// ownPosts are the hooks that post for the steps the plan adds to a case
// ([ownSteps]), from the policy. In both filename cases hook 0 is on
// security_file_permission and hook 1 on security_mmap_file. A helper that
// opens a file and maps a page of it calls security_mmap_file once with the
// file (and with no file for the mappings of its own runtime, which no
// selector matches); it calls security_file_permission only for the report it
// writes to its output, a pipe that the filters on /etc/ reject, so hook 0
// does not post. The unfiltered policy posts for any file under /etc/. The
// filtered one wants /etc/passwd with PROT_WRITE in the protection.
var ownPosts = map[string]map[string][]int{
	"filename_monitoring-adapted": {
		"mmap-etc-passwd-r":  {1},
		"mmap-etc-passwd-rw": {1},
		"mmap-outside-etc-r": nil,
	},
	"filename_monitoring_filtered-adapted": {
		"mmap-etc-passwd-r":   nil,
		"mmap-etc-passwd-rw":  {1},
		"mmap-outside-etc-rw": nil,
	},
}

func init() {
	// The own followchildren cases have one hook, on sys_unlink, which lists
	// /usr/bin/tvw with followChildren. By the model, a process that ran
	// the listed binary before the one that calls has its set, and one that
	// ran only another binary does not.
	ownPosts["followchildren-own-in"] = map[string][]int{
		"listed-direct":                  {0},
		"other-direct":                   nil,
		"listed-execs-other":             {0},
		"other-execs-third":              nil,
		"listed-execs-other-execs-third": {0},
		"parent-listed":                  {0},
		"parent-listed-backfilled":       nil,
		"parent-other":                   nil,
	}
	ownPosts["followchildren-own-notin"] = map[string][]int{
		"listed-direct":                  nil,
		"other-direct":                   {0},
		"listed-execs-other":             nil,
		"other-execs-third":              {0},
		"listed-execs-other-execs-third": nil,
		"parent-listed":                  nil,
		"parent-listed-backfilled":       {0},
		"parent-other":                   {0},
	}
}

// ownEntries are the binary sets in the entry of the process after the steps
// that look at them, by the model, the same for In and NotIn. The entry is
// written with no sets and generation 0, except where the step is backfilled:
// then it has generation 1, the one set of the policy. The filter fills in
// the sets of the parent's binary where the generation differs. A backfilled
// entry is left as it was written.
var ownEntries = map[string]BinarySets{
	"parent-listed":            {Bitset: 1, Generation: 1},
	"parent-listed-backfilled": {Bitset: 0, Generation: 1},
	"parent-other":             {Bitset: 0, Generation: 1},
}

// TestReturnHooksMatchPolicy loads each hook of return-matchreturnargs in a
// machine of its own, as the agent does with kprobe multi disabled, and checks
// the hooks that post for each step against the policy.
func TestReturnHooksMatchPolicy(t *testing.T) {
	tetragonobj.Require(t)
	dir := tetragonobj.Dir(t)
	kv := bpf.KernelVersion{Major: 6, Minor: 12}
	target := kernelbtf.Spec(t, "6.12")
	entry, ret := ObjectNames(kv)
	plan, err := LoadPlan(CorpusDir(), "return-matchreturnargs")
	if err != nil {
		t.Fatal(err)
	}
	machines := make([]*bpfpolicy.Machine, len(plan.Hooks))
	for i, h := range plan.Hooks {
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
		if _, err := bpfpolicy.NewReturnMachine(filepath.Join(dir, ret), target, 1, m); err != nil {
			t.Fatal(err)
		}
		if err := m.LoadReturnAt(0, enc); err != nil {
			t.Fatal(err)
		}
		machines[i] = m
	}
	pid := uint32(2000)
	for _, st := range plan.Steps {
		pid++
		var got []int
		for _, i := range plan.HooksFor(st) {
			out, err := machines[i].Run(st.Call(plan.Hooks[i], pid, 0, plan.Returns[st.Name]))
			if err != nil {
				t.Fatalf("%s: hook %d: %v", st.Name, i, err)
			}
			if out.Posted {
				got = append(got, i)
			}
		}
		if want := policyPosts["return-matchreturnargs"][st.Name]; !slices.Equal(got, want) {
			t.Errorf("%s: the machines posted for hooks %v, the policy says %v", st.Name, got, want)
		}
	}
}
