package verifier

import "github.com/tehmaze/bpf/ebpf/progs"

// iterVMANew runs bpf_iter_task_vma_new(it, task, addr), which starts an
// iterator over the memory areas of the task. The task is the one that
// bpf_get_current_task_btf returned.
func (w *walker) iterVMANew(st *verifierState, pc int) error {
	switch w.p.Type {
	case progs.TypeKprobe, progs.TypeTracepoint, progs.TypePerfEvent, progs.TypeRawTracepoint:
	default:
		return notImpl("kfunc bpf_iter_task_vma_new in %v programs", w.p.Type)
	}
	if err := kfuncArgsSet(st, 3); err != nil {
		return err
	}
	slot, err := w.iterSlot(st, 1, false, iterTaskVMA)
	if err != nil {
		return err
	}
	r := &st.cur().Regs[2]
	switch r.Type {
	case Scalar, PtrToStack, PtrToCtx, PtrToMapValue:
		return errf(KindHelper, "bpf_iter_task_vma_new R2 is %s, expected a pointer to struct task_struct", typeName(r))
	}
	id, err := w.kernelStruct("task_struct")
	if err != nil {
		return err
	}
	c, fixed := r.Var.IsConst()
	if r.Type != PtrToBTFID || !r.BTFKernel || !r.BTFTrusted || r.BTFWalked || r.BTFID != id || r.Off != 0 || !fixed || c != 0 {
		return notImpl("bpf_iter_task_vma_new with a task other than the current one")
	}
	if err := scalarArg(st, 3); err != nil {
		return err
	}
	w.iterStart(st, slot, iterTaskVMA, pc)
	return nil
}

// iterVMANext runs bpf_iter_task_vma_next(it), which returns the next memory
// area or NULL.
func (w *walker) iterVMANext(st *verifierState, pc int) error {
	id, err := w.kernelStruct("vm_area_struct")
	if err != nil {
		return err
	}
	elem := newPtr(PtrToBTFID, 0)
	elem.BTFID, elem.BTFKernel, elem.BTFWalked = id, true, true
	return w.iterNext(st, iterTaskVMA, elem, pc)
}

// iterVMADestroy runs bpf_iter_task_vma_destroy(it).
func (w *walker) iterVMADestroy(st *verifierState, _ int) error {
	return w.iterDestroy(st, iterTaskVMA)
}
