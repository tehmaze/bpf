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
}

// rigs are the loaded hooks of a plan.
type rigs struct {
	plan *Plan
	rigs []*rig
}

// Notes are what the loader left out, by hook.
func (rs *rigs) notes() []string {
	var out []string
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
}

// runStep makes the call of the step in a helper process and in the machines,
// and returns the report of every hook the call reaches.
func (rs *rigs) runStep(st Step) ([]StepReport, error) {
	idxs := rs.plan.HooksFor(st)
	if len(idxs) == 0 {
		return nil, nil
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
		out = append(out, StepReport{Hook: i, Kernel: k, Machine: m, Diffs: Compare(rs.rigs[i].layout, k, m)})
	}
	return out, nil
}

var errNothing = errors.New("no hook reaches the function of the step")
