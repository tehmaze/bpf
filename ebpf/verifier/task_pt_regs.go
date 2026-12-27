package verifier

// taskPtRegs runs bpf_task_pt_regs(task): R0 is a pointer to the struct
// pt_regs of the task, which is never NULL to the verifier. The program may
// read through it and pass it on as an address, and nothing vouches for it.
//
// The task must be one the kernel trusts: the result of
// bpf_get_current_task_btf, an argument of the hook or a member that
// [walker.vouches] accepted. A number is refused. Other kernel pointers are
// taken by some releases and not by others and leave the program unjudged.
func (w *walker) taskPtRegs(st *verifierState) error {
	const name = "task_pt_regs"
	if err := w.callsTaskHelper(name); err != nil {
		return err
	}
	if err := st.checkRegRead(1); err != nil {
		return err
	}
	f := st.cur()
	r := &f.Regs[1]
	r.need()
	switch r.Type {
	case Scalar, PtrToStack, PtrToCtx, PtrToMapValue:
		return typeMismatch(1, r, "ptr_, trusted_ptr_, rcu_ptr_")
	case PtrToBTFID:
	default:
		return notImpl("%s passed to %s", typeName(r), name)
	}
	task, err := w.kernelStruct("task_struct")
	if err != nil {
		return err
	}
	trusted := r.BTFTrusted && !r.BTFUntrusted || !r.kernelObject()
	if !trusted || !r.BTFKernel || r.BTFID != task {
		return notImpl("a kernel object other than a trusted task passed to %s", name)
	}
	if c, ok := r.Var.IsConst(); !ok || c != 0 || r.Off != 0 {
		return notImpl("a task at an offset passed to %s", name)
	}
	regs, err := w.kernelStruct("pt_regs")
	if err != nil {
		return err
	}
	p := newPtr(PtrToBTFID, 0)
	p.BTFID, p.BTFKernel, p.BTFUntrusted = regs, true, true
	for i := 1; i <= 5; i++ {
		f.Regs[i] = notInit()
	}
	f.Regs[0] = p
	return nil
}
