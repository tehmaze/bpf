package tetragondiff

import (
	"fmt"

	"github.com/tehmaze/bpf/internal/tetragon/scenario"
	"github.com/tehmaze/bpf/tetragon"
)

// ownPlan is a case of our own: a policy and the steps to run it with. The
// corpus has no recorded run of it, so the machine and the kernel are compared
// with each other and the expectation of each step is derived from the policy
// (see [OwnMultiCases]).
type ownPlan struct {
	// policy is the TracingPolicy.
	policy string

	// steps are the steps in order: the name, the helper path the step
	// starts as ("" for the first of [scenario.HelperPaths]), and the command
	// line.
	steps []ownStepDef
}

type ownStepDef struct {
	name, bin string
	args      []string

	// parent and backfilled describe the entry of the process: the binary of
	// its direct parent, and whether it has the current generation.
	parent     string
	backfilled bool
}

// OwnMultiCases are cases of our own that run like [MultiCases], from
// [ownPlans]. Each has one hook with a matchBinaries section with
// followChildren, which no recorded case has alone: the recording of the
// agent for followchildren has a second hook without it, and the programs of
// the set share the options of a selector index, so the recording does not show
// a section that follows. The cases show the filter of the programs and the
// contents of the maps that the model writes, the kernel and the machine given
// the same entry for the process. They say nothing about what the exec sensor
// of the agent leaves in an entry when a process execs: no recorded run shows
// that yet.
var OwnMultiCases = []string{"followchildren-own-in", "followchildren-own-notin"}

// ownHeader and ownHook make the policy of an own case: sys_unlink with the
// matchBinaries operator op and followChildren on /usr/bin/tvw.
const ownHeader = `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: %s
spec:
  kprobes:
  - call: sys_unlink
    syscall: true
    message: %s
    args:
    - index: 0
      type: string
    selectors:
    - matchBinaries:
      - operator: %s
        followChildren: true
        values: [/usr/bin/tvw]
`

// ownFollowSteps are the steps both own cases make: the listed binary calls
// unlink directly, another binary does, the listed binary execs another one
// that does, and another binary execs a third that does.
func ownFollowSteps() []ownStepDef {
	listed, other, third := scenario.HelperPaths[0], scenario.HelperPaths[1], scenario.HelperPaths[2]
	return []ownStepDef{
		{name: "listed-direct", args: []string{"unlink", "/tmp/own-1"}},
		{name: "other-direct", bin: other, args: []string{"unlink", "/tmp/own-2"}},
		{name: "listed-execs-other", args: []string{"exec", other, "unlink", "/tmp/own-3"}},
		{name: "other-execs-third", bin: other, args: []string{"exec", third, "unlink", "/tmp/own-4"}},
		{name: "listed-execs-other-execs-third", args: []string{"exec", other, "exec", third, "unlink", "/tmp/own-5"}},
		// The entry says what the parent ran, and nothing else: no exec
		// of its own. The filter reads that entry, so these steps test it
		// given an entry; they say nothing about what an agent makes of a
		// parent. The helper's real parent is the test, whatever the entry
		// says. The grandparent cannot be expressed: the entry of a parent
		// always has PID 1 as its own parent.
		{name: "parent-listed", bin: other, args: []string{"unlink", "/tmp/own-6"}, parent: listed},
		{name: "parent-listed-backfilled", bin: other, args: []string{"unlink", "/tmp/own-7"}, parent: listed, backfilled: true},
		{name: "parent-other", bin: other, args: []string{"unlink", "/tmp/own-8"}, parent: third},
	}
}

var ownPlans = map[string]ownPlan{
	"followchildren-own-in": {
		policy: fmt.Sprintf(ownHeader, "own-followchildren-in", "own-in", "In"),
		steps:  ownFollowSteps(),
	},
	"followchildren-own-notin": {
		policy: fmt.Sprintf(ownHeader, "own-followchildren-notin", "own-notin", "NotIn"),
		steps:  ownFollowSteps(),
	},
}

// loadOwn makes the plan of an own case.
func loadOwn(name string, o ownPlan) (*Plan, error) {
	pols, err := tetragon.Parse([]byte(o.policy), tetragon.ParseOptions{Release: tetragon.ReleaseLatest})
	if err != nil {
		return nil, fmt.Errorf("case %s: %w", name, err)
	}
	if len(pols) != 1 {
		return nil, fmt.Errorf("case %s: the policy has %d policies", name, len(pols))
	}
	p := &Plan{Name: name, Policy: pols[0], Hooks: pols[0].Hooks(), Skipped: map[string]string{}}
	for _, s := range o.steps {
		bin := s.bin
		if bin == "" {
			bin = scenario.HelperPaths[0]
		}
		st, err := ownStepOf(name, bin, s.parent, s.backfilled, append([]string{s.name}, s.args...))
		if err != nil {
			return nil, err
		}
		p.Steps = append(p.Steps, st)
	}
	return p, nil
}
