//go:build linux

package tetragondiff

import (
	"errors"
	"fmt"
	"os"
)

// StepReport is what one hook did for one step on both sides.
type StepReport struct {
	// Hook is the index of the hook in the plan.
	Hook int

	// Kernel and Machine are what the programs did.
	Kernel, Machine Observation

	// Diffs are the differences, empty when the two sides agree.
	Diffs []string

	// Sets are the binary sets in the entry of the process after the call,
	// for a step that looks at them ([Step.Parent], [Step.Backfilled]); nil
	// for the others.
	Sets *EntrySets
}

// rigs are the loaded hooks of a plan.
type rigs struct {
	plan *Plan
	rigs []*rig

	// base is the rig that owns what the rigs of a kprobe-multi set share;
	// nil when each hook has its own program set.
	base *rig
}

// Notes are what the loader left out, by hook.
func (rs *rigs) notes() []string {
	var out []string
	if rs.base != nil {
		for _, n := range rs.base.notes {
			out = append(out, "set: "+n)
		}
	}
	for i, r := range rs.rigs {
		for _, n := range r.notes {
			out = append(out, fmt.Sprintf("hook %d: %s", i, n))
		}
	}
	return out
}

func (rs *rigs) close() {
	for _, r := range rs.rigs {
		r.close()
	}
	rs.base.close()
}

// runStep makes the call of the step in a helper process and in the machines,
// and returns the report of every hook the call reaches.
func (rs *rigs) runStep(st Step) ([]StepReport, error) {
	idxs := rs.plan.HooksFor(st)
	if len(idxs) == 0 {
		return nil, nil
	}
	if rs.base != nil && len(idxs) > 1 {
		// The programs of the set send to one ring. The events carry the
		// func_id of their hook, which tells hooks on different functions
		// apart; hooks on one function cannot be (and the agent refuses them).
		seen := map[string]bool{}
		for _, i := range idxs {
			fn := normFn(rs.plan.Hooks[i].Call)
			if seen[fn] {
				return nil, skipf("the step reaches several hooks on %s", fn)
			}
			seen[fn] = true
		}
	}
	c, err := startChild(st.Args)
	if err != nil {
		return nil, err
	}
	pid, uid := c.pid(), uint32(os.Geteuid()) //nolint:gosec // a user id.
	for _, i := range idxs {
		if err := rs.rigs[i].prepare(st, pid, uid); err != nil {
			c.abort()
			return nil, fmt.Errorf("hook %d: %w", i, err)
		}
	}
	res, killed, err := c.release()
	if err != nil {
		return nil, err
	}
	var out []StepReport
	for _, i := range idxs {
		k, m, err := rs.rigs[i].finish(pid, ReturnRegister(res.Ret, res.Errno), killed, !killed)
		if err != nil {
			return nil, fmt.Errorf("hook %d: %w", i, err)
		}
		rep := StepReport{Hook: i, Kernel: k, Machine: m, Diffs: Compare(rs.rigs[i].layout, k, m)}
		if st.checksEntry() {
			if rep.Sets, err = rs.rigs[i].entrySets(pid); err != nil {
				return nil, fmt.Errorf("hook %d: %w", i, err)
			}
		}
		out = append(out, rep)
	}
	if err := rs.checkTags(idxs); err != nil {
		return nil, err
	}
	return out, nil
}

var errNothing = errors.New("no hook reaches the function of the step")

// checkTags checks the func_id of every event the programs of a kprobe-multi
// set sent for the step: it must be that of a hook the step reaches. An entry
// event with the id of another hook is a program that read the wrong slot of
// config_map; a return event with another id is a return program that got the
// wrong rank as its cookie, or whose slot holds the config of another hook, as
// when two ranks are swapped on the kernel side.
func (rs *rigs) checkTags(reached []int) error {
	b := rs.base
	if b == nil || !b.tagged {
		return nil
	}
	want := map[uint64]bool{}
	for _, i := range reached {
		want[uint64(i)+1] = true //nolint:gosec // a small count
	}
	for rg, evs := range b.cache {
		side := "entry"
		if rg == b.retRing {
			side = "return"
		}
		for _, e := range evs {
			if !want[e.FuncID] {
				return fmt.Errorf("a %s event of the set carries func_id %d, the id of hook %d, but the step reaches hooks %v: "+
					"the program read the config of the wrong hook", side, e.FuncID, int(e.FuncID)-1, reached) //nolint:gosec // a small count
			}
		}
	}
	return nil
}
