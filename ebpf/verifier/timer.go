package verifier

import (
	"slices"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// timerSize is the size of struct bpf_timer.
const timerSize = 16

// timerCallback is a subprogram that the kernel runs when a timer in a value
// of a map expires.
type timerCallback struct {
	start int
	m     *MapSpec
}

// judgesTimers reports whether the target kernel knows struct bpf_timer. An
// older one takes the bytes for plain data.
func (c *config) judgesTimers() bool { return c.since(5, 15) }

// timerHelper runs a call of one of the bpf_timer helpers. It reports whether
// id is one of them.
func (w *walker) timerHelper(st *verifierState, id int32) (bool, error) {
	args := 1
	switch id {
	case ebpf.HelperTimerInit, ebpf.HelperTimerStart:
		args = 3
	case ebpf.HelperTimerSetCallback:
		args = 2
	case ebpf.HelperTimerCancel:
	default:
		return false, nil
	}
	if !w.c.privileged {
		return true, notImpl("helper %s without privilege", helperLabel(id))
	}
	for regno := 1; regno <= args; regno++ {
		if err := st.checkRegRead(regno); err != nil {
			return true, err
		}
	}
	f := st.cur()
	r := f.Regs[1]
	if r.Type != PtrToMapValue {
		return true, typeMismatch(1, &r, "map_value")
	}
	c, ok := r.Var.IsConst()
	if !ok {
		return true, errf(KindHelper, "R1 doesn't have constant offset. bpf_timer has to be at the constant offset")
	}
	m := mapOf(&r)
	if !m.HasTimer {
		return true, errf(KindHelper, "map '%s' has no valid bpf_timer", m.Name)
	}
	if off := int64(r.Off) + int64(c); off != int64(m.TimerOff) {
		return true, errf(KindHelper, "off %d doesn't point to 'struct bpf_timer' that is at %d", off, m.TimerOff)
	}
	switch id {
	case ebpf.HelperTimerInit:
		if f.Regs[2].Type != ConstPtrToMap {
			return true, typeMismatch(2, &f.Regs[2], "map_ptr")
		}
		if mapOf(&f.Regs[2]) != m {
			return true, errf(KindHelper, "timer pointer in R1 doesn't match map pointer in R2")
		}
	case ebpf.HelperTimerSetCallback:
		if f.Regs[2].Type != PtrToFunc {
			return true, typeMismatch(2, &f.Regs[2], "func")
		}
		if err := w.queueTimer(timerCallback{start: int(f.Regs[2].Off), m: m}); err != nil {
			return true, err
		}
	}
	f.Regs[0] = unknownScalar()
	for regno := 1; regno <= 5; regno++ {
		f.Regs[regno] = notInit()
	}
	return true, nil
}

// queueTimer adds cb to the callbacks that still need their own walk. One walk
// stands for every timer of the map that is given the callback, as it starts
// from the same state.
func (w *walker) queueTimer(cb timerCallback) error {
	if w.g.tailCalls[w.g.sub[cb.start]] {
		return notImpl("tail call in a timer callback")
	}
	w.timerSets++
	if !slices.Contains(w.timers, cb) {
		w.timers = append(w.timers, cb)
	}
	return nil
}

// runTimers walks the queued timer callbacks. Each starts with a stack of its
// own and gets the map, and the key and the value of the timer's element.
func (w *walker) runTimers() error {
	for ; w.timersDone < len(w.timers); w.timersDone++ {
		cb := w.timers[w.timersDone]
		init := newVerifierState(w.lim.stack, !w.c.privileged)
		f := newFuncState(0, -1, w.g.sub[cb.start], w.lim.stack, !w.c.privileged)
		for i, t := range []ValueType{ConstPtrToMap, PtrToMapKey, PtrToMapValue} {
			f.Regs[i+1] = newPtr(t, 0)
			f.Regs[i+1].Map = cb.m
		}
		if cb.m.HasSpinLock {
			f.Regs[3].ID = w.newID()
		}
		init.Frames[0] = f
		init.InsnIdx = cb.start
		before := w.processed
		w.inTimer = true
		err := w.walkFrom(init)
		w.inTimer = false
		w.timerCost += w.processed - before
		if err != nil {
			return err
		}
	}
	return nil
}

// checkTimerCost leaves a program unjudged when the kernel, which walks a
// callback again each time it is set, may run into a limit that this walk
// stays below.
func (w *walker) checkTimerCost() error {
	again := w.timerSets - len(w.timers)
	if again > 0 && (w.timerSets >= maxJmpSeq/2 || w.processed+again*w.timerCost > w.lim.complexity) {
		return notImpl("timer callback set %d times", w.timerSets)
	}
	return nil
}

// exitTimer checks the return of a timer callback, which must be zero.
func (w *walker) exitTimer(st *verifierState) error {
	if len(st.Refs) > 0 {
		r := st.Refs[0]
		return errf(KindHelper, "Unreleased reference id=%d alloc_insn=%d", r.ID, r.Insn)
	}
	if st.Lock.Map != nil {
		return errf(KindHelper, "bpf_spin_unlock is missing")
	}
	if err := st.checkRegRead(0); err != nil {
		return err
	}
	r0 := &st.cur().Regs[0]
	r0.need()
	if r0.Type != Scalar {
		return errf(KindReturn, "At async callback return the register R0 is not a known value (%s)", typeName(r0))
	}
	if c, ok := r0.Var.IsConst(); !ok || c != 0 {
		return errf(KindReturn, "At async callback return the register R0 has smin=%d smax=%d should have been in [0, 0]",
			r0.Var.SMin, r0.Var.SMax)
	}
	return nil
}

// timerSleeps checks a call of helper name in a timer callback of a program
// that may sleep. The callback itself may not. Linux 5.15 to 6.12 take the
// helpers that sleep all the same, 6.18 refuses them, 6.19 to 7.1 take those
// of syscall programs again, and 7.2 on refuse them all.
func (w *walker) timerSleeps(name string) error {
	if !w.inTimer || !w.p.sleepable() {
		return nil
	}
	switch name {
	case "copy_from_user", "sys_bpf", "sys_close", "btf_find_by_name_kind":
	default:
		return nil
	}
	switch {
	case !w.c.since(6, 13):
		return nil
	case !w.c.since(6, 18):
		return notImpl("helper %s in a timer callback before Linux 6.18", name)
	case name != "copy_from_user" && w.c.since(6, 19) && !w.c.since(7, 2):
		return nil
	}
	return errf(KindHelper, "helper %s might sleep in a timer callback", name)
}

// checkTimerBytes rejects an access of size bytes at the map value pointer in
// r plus insnOff that may touch the value's timer.
func (w *walker) checkTimerBytes(r *regState, insnOff, size int) error {
	m := mapOf(r)
	if !m.HasTimer || !w.c.judgesTimers() {
		return nil
	}
	off := int64(r.Off) + int64(insnOff)
	lo, hi := off+r.Var.SMin, off+int64(r.Var.UMax)+int64(size)
	timer := int64(m.TimerOff)
	if lo < timer+timerSize && timer < hi {
		return errf(KindMemAccess, "bpf_timer cannot be accessed directly by load/store")
	}
	return nil
}

// checkTimerMaps checks the maps with a timer that a program loads: tracing
// programs may not use one before Linux 7.0.
func checkTimerMaps(p *Program, c *config) error {
	if !c.judgesTimers() {
		return nil
	}
	slot := 0
	for i := range p.Instructions {
		in := &p.Instructions[i]
		m := loadedMap(p, in)
		switch {
		case m == nil:
		case m.Inner != nil && m.Inner.HasTimer:
			return notImpl("timer in the values of an inner map")
		case m.HasTimer:
			switch m.Type {
			case maps.TypeArray, maps.TypeHash, maps.TypeLRUHash:
			default:
				return notImpl("timer in the values of a map of type %v", m.Type)
			}
			if m.Flags&(mapFlagRdonlyProg|mapFlagWronlyProg) != 0 {
				return notImpl("timer in a map with access flags")
			}
			if lockMapAllowed(p.Type) || c.since(7, 0) {
				break
			}
			if p.Type == progs.TypeRawTracepointWritable && !c.since(6, 1) {
				// Linux 5.15 takes it and 6.1 does not.
				return notImpl("timer in a %v program before Linux 6.1", p.Type)
			}
			return &Error{Insn: slot, Kind: KindOther, Msg: "tracing progs cannot use bpf_timer yet"}
		}
		slot += in.Slots()
	}
	return nil
}
