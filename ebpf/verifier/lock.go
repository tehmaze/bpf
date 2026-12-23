package verifier

import (
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// Helper IDs of the spin lock helpers.
const (
	helperSpinLock   = 93
	helperSpinUnlock = 94
)

// spinLockSize is the size of struct bpf_spin_lock.
const spinLockSize = 4

// heldLock is the spin lock a path holds: the map of the value it sits in
// and the ID of the pointer that locked it. Map is nil when no lock is held.
type heldLock struct {
	Map *MapSpec
	ID  uint32
}

// lockCovers reports whether the lock held in old stands for the one held
// in cur, under the ID renaming of the comparison.
func lockCovers(old, cur heldLock, ids map[uint32]uint32) bool {
	if old.Map != cur.Map || (old.ID == 0) != (cur.ID == 0) {
		return false
	}
	return idCovers(old.ID, cur.ID, ids)
}

// lockHelper runs a call of bpf_spin_lock or bpf_spin_unlock. It reports
// whether id is one of them.
func (w *walker) lockHelper(st *verifierState, id int32) (bool, error) {
	if id != helperSpinLock && id != helperSpinUnlock {
		return false, nil
	}
	if err := st.checkRegRead(1); err != nil {
		return true, err
	}
	f := st.cur()
	r := f.Regs[1]
	if r.Type != PtrToMapValue {
		return true, typeMismatch(1, &r, "map_value")
	}
	c, ok := r.Var.IsConst()
	if !ok {
		return true, errf(KindHelper, "R1 doesn't have constant offset. bpf_spin_lock has to be at the constant offset")
	}
	m := mapOf(&r)
	if !m.HasSpinLock {
		return true, errf(KindHelper, "map '%s' has no valid bpf_spin_lock", m.Name)
	}
	if m.Flags&mapFlagRdonlyProg != 0 {
		// Taking the lock writes the lock word, which the program
		// cannot write; whether the kernel takes such a map is not
		// known.
		return true, notImpl("spin lock in a map the program cannot write")
	}
	if off := int64(r.Off) + int64(c); off != int64(m.SpinLockOff) {
		return true, errf(KindHelper, "off %d doesn't point to 'struct bpf_spin_lock' that is at %d", off, m.SpinLockOff)
	}
	if w.inTimer && !w.c.since(6, 6) {
		// Linux 5.15 and 6.1 lose track of a lock that a timer callback
		// takes in the value it was given.
		return true, notImpl("spin lock in a timer callback before Linux 6.6")
	}
	lock := heldLock{Map: r.Map, ID: r.ID}
	if id == helperSpinLock {
		// A second lock is a helper call under the first, which
		// callHelper has refused.
		st.Lock = lock
	} else {
		if st.Lock.Map == nil {
			return true, errf(KindHelper, "bpf_spin_unlock without taking a lock")
		}
		if st.Lock != lock {
			return true, errf(KindHelper, "bpf_spin_unlock of different lock")
		}
		st.Lock = heldLock{}
	}
	for regno := 0; regno <= 5; regno++ {
		f.Regs[regno] = notInit()
	}
	return true, nil
}

// checkLockBytes rejects an access of size bytes at the map value pointer
// in r plus insnOff that may touch the value's spin lock.
func checkLockBytes(r *regState, insnOff, size int) error {
	m := mapOf(r)
	if !m.HasSpinLock {
		return nil
	}
	off := int64(r.Off) + int64(insnOff)
	lo, hi := off+r.Var.SMin, off+int64(r.Var.UMax)+int64(size)
	lock := int64(m.SpinLockOff)
	if lo < lock+spinLockSize && lock < hi {
		return errf(KindMemAccess, "bpf_spin_lock cannot be accessed directly by load/store")
	}
	return nil
}

// checkKptrBytes leaves unjudged an access of size bytes at the map value
// pointer in r plus insnOff that may touch a kptr field of the value.
func checkKptrBytes(r *regState, insnOff, size int) error {
	m := mapOf(r)
	if len(m.Kptrs) == 0 {
		return nil
	}
	off := int64(r.Off) + int64(insnOff)
	lo, hi := off+r.Var.SMin, off+int64(r.Var.UMax)+int64(size)
	for _, k := range m.Kptrs {
		if lo < int64(k)+kptrSize && int64(k) < hi {
			return notImpl("access to a kptr field of a map value")
		}
	}
	return nil
}

// kptrSize is the size of a kptr field.
const kptrSize = 8

// checkLockMaps rejects a tracing program that loads a map whose values
// hold a spin lock.
func checkLockMaps(p *Program) error {
	slot := 0
	for i := range p.Instructions {
		in := &p.Instructions[i]
		if m := loadedMap(p, in); m != nil && m.HasSpinLock {
			if p.Type == progs.TypeSocketFilter {
				// Which releases refuse a spin lock in a socket filter
				// is not known.
				return notImpl("spin lock in a socket filter")
			}
			if !lockMapAllowed(p.Type) {
				return &Error{Insn: slot, Kind: KindOther, Msg: "tracing progs cannot use bpf_spin_lock yet"}
			}
		}
		slot += in.Slots()
	}
	return nil
}

// loadedMap returns the map that the LD_IMM64 in loads, or nil.
func loadedMap(p *Program, in *ebpf.Instruction) *MapSpec {
	if in.Op != ebpf.OpLdImm64 {
		return nil
	}
	switch in.Src {
	case ebpf.PseudoMapFD, ebpf.PseudoMapIdx, ebpf.PseudoMapValue, ebpf.PseudoMapIdxValue:
		if m := int(in.Imm); m >= 0 && m < len(p.Maps) {
			return &p.Maps[m]
		}
	}
	return nil
}

// lockMapAllowed reports whether a program of type t may use a map whose
// values hold a spin lock: tracing programs may not.
func lockMapAllowed(t progs.Type) bool {
	switch t {
	case progs.TypeKprobe, progs.TypeTracepoint, progs.TypePerfEvent, progs.TypeRawTracepoint,
		progs.TypeRawTracepointWritable:
		return false
	}
	return true
}
