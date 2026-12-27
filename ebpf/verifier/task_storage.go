package verifier

import (
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// tracesTasks returns an error where the oracle runs do not show what the
// kernel makes of the helper name, one of those that take or return the
// current task: they cover the tracing program types from Linux 5.15 on.
func (w *walker) tracesTasks(name string) error {
	switch w.p.Type {
	case progs.TypeKprobe, progs.TypeTracepoint, progs.TypePerfEvent, progs.TypeRawTracepoint, progs.TypeTracing, progs.TypeLSM:
	default:
		return notImpl("helper %s in %v programs", name, w.p.Type)
	}
	if !w.c.since(5, 15) {
		return notImpl("helper %s before Linux 5.15", name)
	}
	return nil
}

// callsTaskHelper is [walker.tracesTasks] for the helpers that syscall
// programs are judged calling too.
func (w *walker) callsTaskHelper(name string) error {
	if w.p.Type == progs.TypeSyscall {
		_, err := w.refKfuncTarget("task_struct")
		return err
	}
	return w.tracesTasks(name)
}

// taskStorageHelper runs bpf_task_storage_get(map, task, value, flags), which
// returns the value of the task in the map or NULL, and
// bpf_task_storage_delete(map, task). The task is the one that
// bpf_get_current_task_btf returned; another one, such as a member that
// points to a task, is taken by some releases and not by others and leaves
// the program unjudged.
func (w *walker) taskStorageHelper(st *verifierState, name string) error {
	if err := w.tracesTasks(name); err != nil {
		return err
	}
	f := st.cur()
	args := 2
	if name == "task_storage_get" {
		args = 4
	}
	for r := 1; r <= args; r++ {
		if err := st.checkRegRead(r); err != nil {
			return err
		}
		f.Regs[r].need()
	}
	if f.Regs[1].Type != ConstPtrToMap {
		return typeMismatch(1, &f.Regs[1], "map_ptr")
	}
	m := f.Regs[1].Map
	if m == nil || f.Regs[1].Inner {
		return notImpl("helper %s on a map that is not known", name)
	}
	if !mapAllowed(name, m.Type) {
		return errf(KindHelper, "cannot pass map_type %d into func %s", m.Type, name)
	}
	if m.HasSpinLock || m.HasTimer || len(m.Kptrs) > 0 {
		return notImpl("task storage with a lock, a timer or a kptr in its value")
	}
	if err := w.storageTask(&f.Regs[2], name); err != nil {
		return err
	}
	if name == "task_storage_get" {
		if err := w.storageValue(st, m, name); err != nil {
			return err
		}
	}
	for r := 1; r <= 5; r++ {
		f.Regs[r] = notInit()
	}
	if name == "task_storage_delete" {
		f.Regs[0] = unknownScalar()
		return nil
	}
	v := newPtr(PtrToMapValueOrNull, 0)
	v.Map, v.ID = m, w.newID()
	f.Regs[0] = v
	return nil
}

// storageTask checks r, the task argument in R2 of the helper name.
func (w *walker) storageTask(r *regState, name string) error {
	switch r.Type {
	case Scalar:
		if isZero(r) && w.c.since(6, 2) {
			if !w.c.since(6, 6) {
				return notImpl("NULL for the task of %s before Linux 6.6", name)
			}
			return nil
		}
		return typeMismatch(2, r, "ptr_, trusted_ptr_, rcu_ptr_")
	case PtrToStack, PtrToCtx, PtrToMapValue:
		return typeMismatch(2, r, "ptr_, trusted_ptr_, rcu_ptr_")
	case PtrToBTFID:
	default:
		return notImpl("%s passed to %s", typeName(r), name)
	}
	id, err := w.kernelStruct("task_struct")
	if err != nil {
		return err
	}
	if !r.BTFTrusted || !r.BTFKernel || r.BTFID != id {
		return notImpl("a kernel object other than the current task passed to %s", name)
	}
	if c, ok := r.Var.IsConst(); !ok || c != 0 || r.Off != 0 {
		return errf(KindHelper, "R2 must have zero offset when passed to %s", name)
	}
	return nil
}

// storageValue checks the initial value in R3 that bpf_task_storage_get may
// be given for a value it creates: NULL or memory of the size of a value.
func (w *walker) storageValue(st *verifierState, m *MapSpec, name string) error {
	r := &st.cur().Regs[3]
	switch {
	case isZero(r):
		return nil
	case r.Type == Scalar, r.Type == PtrToCtx, r.Type == PtrToBTFID:
		return typeMismatch(3, r, "fp, pkt, pkt_meta, map_key, map_value")
	case r.Type == PtrToStack, r.Type == PtrToMapValue && r.Map != nil && r.Map.Type != maps.TypeInsnArray:
		return w.helperMem(st, 3, int(m.ValueSize), false)
	}
	return notImpl("%s for the initial value of %s", typeName(r), name)
}
