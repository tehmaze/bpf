package verifier

import (
	"github.com/tehmaze/bpf/ebpf"
)

// helperLoop is bpf_loop, the helper that calls a subprogram a number of
// times.
const helperLoop = ebpf.HelperLoop

// isCallbackSite reports whether in calls a helper that runs a callback.
func isCallbackSite(in *ebpf.Instruction) bool {
	return in != nil && in.Op == ebpf.OpCall && in.Src == ebpf.CallHelper && in.Imm == helperLoop
}

// loopHelper runs a call of bpf_loop. The path goes on past the call as if
// the callback never ran, and w.spawn takes the path that enters it. When the
// callback returns, its path comes back to the call, which runs it again
// until the states at the call converge or the loop count is used up. That
// is how Linux 6.6 on checks callbacks; older releases walk the callback once,
// which lets programs through that fault on a second iteration, so their
// verdicts are not judged.
func (w *walker) loopHelper(st *verifierState) error {
	if !w.c.since(6, 6) {
		return notImpl("callbacks before Linux 6.6")
	}
	if len(st.Refs) > 0 {
		return notImpl("callback with references held")
	}
	f := st.cur()
	for regno := 1; regno <= 4; regno++ {
		if err := st.checkRegRead(regno); err != nil {
			return err
		}
	}
	n, fn, arg := &f.Regs[1], &f.Regs[2], &f.Regs[3]
	if n.Type != Scalar {
		return typeMismatch(1, n, "scalar")
	}
	if fn.Type != PtrToFunc {
		return typeMismatch(2, fn, "func")
	}
	if arg.Type != PtrToStack && !isZero(arg) {
		return typeMismatch(3, arg, "fp")
	}
	if f.Regs[4].isPtr() && !w.c.privileged {
		return errf(KindPointerArith, "R4 leaks addr into helper function")
	}
	target := int(fn.Off)
	if w.globals[target] != nil {
		return notImpl("global function as a callback")
	}
	pc := st.InsnIdx
	if uint64(f.CallbackDepth) < n.Var.UMax {
		if len(st.Frames) >= w.lim.frames {
			return errf(KindLimit, "the call stack of %d frames is too deep", len(st.Frames)+1)
		}
		alt := st.clone()
		caller := alt.cur()
		caller.CallbackDepth++
		callee := newFuncState(len(alt.Frames), pc, w.g.sub[target], w.lim.stack, !w.c.privileged)
		callee.Callback = true
		callee.Regs[1] = unknownScalar()
		callee.Regs[2] = caller.Regs[3]
		w.noteCall(caller.Subprog, callee.Subprog, pc)
		alt.Frames = append(alt.Frames, callee)
		alt.Cur++
		alt.InsnIdx = target
		w.spawn = alt
		w.callbacks++
	}
	f.CallbackDepth = 0
	f.Regs[0] = unknownScalar()
	for r := 1; r <= 5; r++ {
		f.Regs[r] = notInit()
	}
	return nil
}

// exitCallback returns from a callback to the call that ran it, which runs
// again to call it once more or to go on.
func (w *walker) exitCallback(st *verifierState) error {
	if len(st.Refs) > 0 {
		return notImpl("return from a callback with references held")
	}
	if err := st.checkRegRead(0); err != nil {
		return err
	}
	f := st.cur()
	r0 := &f.Regs[0]
	r0.need()
	if r0.Type != Scalar {
		return errf(KindReturn, "R0 not a scalar value")
	}
	if r0.Var.SMin < 0 || r0.Var.SMax > 1 {
		return errf(KindReturn, "At callback return the register R0 has smin=%d smax=%d should have been in [0, 1]",
			r0.Var.SMin, r0.Var.SMax)
	}
	st.InsnIdx = f.CallSite
	st.Frames = st.Frames[:st.Cur]
	st.Cur--
	return nil
}

// inCallback reports whether the path runs inside a callback.
func (s *verifierState) inCallback() bool {
	for _, f := range s.Frames[:s.Cur+1] {
		if f.Callback {
			return true
		}
	}
	return false
}

// sameIterations reports whether the callbacks that st runs in were called with
// the same scalars as they were on the path to s. When a callback returns, what
// changed since its call becomes unknown, so a path from s does not stand for
// one from st otherwise. anc is the last state stored on the path of st.
func sameIterations(s, anc *stored, st *verifierState) bool {
	for _, f := range st.Frames[:st.Cur+1] {
		if !f.Callback {
			continue
		}
		a, b := prevIteration(s.parent, f.CallSite), prevIteration(anc, f.CallSite)
		if a != b && (a == nil || b == nil || !sameScalars(a, b)) {
			return false
		}
	}
	return true
}

// sameScalars reports whether the registers and spills that are scalars in both
// a and b hold the same values.
func sameScalars(a, b *verifierState) bool {
	if len(a.Frames) != len(b.Frames) {
		return false
	}
	ids, back := map[uint32]uint32{}, map[uint32]uint32{}
	for i, af := range a.Frames {
		bf := b.Frames[i]
		for r := range af.Regs {
			if differ(&af.Regs[r], &bf.Regs[r], ids, back) {
				return false
			}
		}
		for slot, ar := range af.Stack.spills {
			if br := bf.Stack.spills[slot]; ar != nil && br != nil && differ(ar, br, ids, back) {
				return false
			}
		}
	}
	return true
}
