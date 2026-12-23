package verifier

import (
	"github.com/tehmaze/bpf/ebpf"
)

// kfuncDef is a kfunc the walk has rules for.
type kfuncDef struct {
	// major and minor are the release that added the kfunc.
	major, minor uint16

	// call runs a call of the kfunc at instruction pc.
	call func(w *walker, st *verifierState, pc int) error
}

// kfuncs are the kfuncs the walk judges, the ones the interpreter runs. A
// call of any other kfunc leaves the program unjudged.
var kfuncs = map[string]kfuncDef{
	"bpf_iter_num_new":     {6, 4, (*walker).iterNumNew},
	"bpf_iter_num_next":    {6, 4, (*walker).iterNumNext},
	"bpf_iter_num_destroy": {6, 4, (*walker).iterNumDestroy},
	// The kernels have had these since 6.7; the oracle ran them from 6.12 on.
	"bpf_iter_task_vma_new":     {6, 12, (*walker).iterVMANew},
	"bpf_iter_task_vma_next":    {6, 12, (*walker).iterVMANext},
	"bpf_iter_task_vma_destroy": {6, 12, (*walker).iterVMADestroy},

	"bpf_copy_from_user_str": {6, 12, (*walker).copyFromUserStr},
	"bpf_strnstr":            {6, 17, (*walker).strSearch},
	"bpf_strncasestr":        {6, 19, (*walker).strSearch},

	// A test kfunc of the kernel's own, which takes memory and its length.
	// The oracle ran it from 6.1 on, in syscall programs.
	"bpf_kfunc_call_test_mem_len_pass1": {6, 1, (*walker).syscallMemLen},

	"bpf_dynptr_from_skb":      {6, 4, (*walker).dynptrFromSkb},
	"bpf_dynptr_from_xdp":      {6, 4, (*walker).dynptrFromXdp},
	"bpf_dynptr_from_skb_meta": {6, 18, (*walker).dynptrFromSkbMeta},
	"bpf_dynptr_slice":         {6, 4, (*walker).dynptrSlice},
	"bpf_dynptr_slice_rdwr":    {6, 4, (*walker).dynptrSliceRdwr},
	"bpf_dynptr_adjust":        {6, 5, (*walker).dynptrAdjust},
	"bpf_dynptr_is_null":       {6, 5, (*walker).dynptrQuery},
	"bpf_dynptr_is_rdonly":     {6, 5, (*walker).dynptrQuery},
	"bpf_dynptr_size":          {6, 5, (*walker).dynptrQuery},
	"bpf_dynptr_clone":         {6, 5, (*walker).dynptrClone},
	"bpf_dynptr_memset":        {6, 18, (*walker).dynptrMemset},
	"bpf_dynptr_copy":          {6, 18, (*walker).dynptrCopy},

	"bpf_probe_read_user_dynptr":       {6, 18, (*walker).dynptrProbeRead},
	"bpf_probe_read_kernel_dynptr":     {6, 18, (*walker).dynptrProbeRead},
	"bpf_probe_read_user_str_dynptr":   {6, 18, (*walker).dynptrProbeRead},
	"bpf_probe_read_kernel_str_dynptr": {6, 18, (*walker).dynptrProbeRead},
}

// traceKfuncs are the kfuncs the walk judges in tracing and LSM programs too.
var traceKfuncs = map[string]bool{
	"bpf_iter_num_new": true, "bpf_iter_num_next": true, "bpf_iter_num_destroy": true,
	"bpf_strnstr": true, "bpf_strncasestr": true,
}

func init() {
	for name, k := range refKfuncs {
		// The cells start at Linux 6.6; refKfuncTarget keeps to its releases.
		kfuncs[name] = kfuncDef{6, 6, k.call}
	}
}

// kfuncName returns the name of the kfunc that the call in names: the
// extern its immediate indexes.
func (w *walker) kfuncName(in *ebpf.Instruction) (string, error) {
	if in.Imm < 0 || int(in.Imm) >= len(w.p.Externs) {
		return "", errf(KindStructure, "kfunc call names extern %d of %d", in.Imm, len(w.p.Externs))
	}
	x := w.p.Externs[in.Imm]
	if x.Kind != ebpf.ExternKfunc {
		return "", errf(KindStructure, "kfunc call names %s %s", x.Kind, x.Name)
	}
	return x.Name, nil
}

// callKfunc runs a call of a kernel function.
func (w *walker) callKfunc(st *verifierState, in *ebpf.Instruction, pc int) error {
	name, err := w.kfuncName(in)
	if err != nil {
		return err
	}
	k, ok := kfuncs[name]
	if !ok {
		return notImpl("kfunc %s", name)
	}
	if w.trace != nil && (w.trace.iter || !traceKfuncs[name]) {
		return notImpl("kfunc %s in %v programs", name, w.p.Type)
	}
	if !w.c.since(k.major, k.minor) {
		return notImpl("kfunc %s before Linux %d.%d", name, k.major, k.minor)
	}
	if !w.p.GPL {
		return notImpl("kfunc call from a program that is not GPL-compatible")
	}
	if st.Lock.Map != nil {
		// Linux 7.3 lets a program run an iterator under a spin lock;
		// the release that started to is not known.
		return notImpl("kfunc call while holding a spin lock")
	}
	return k.call(w, st, pc)
}

// isIterNext reports whether the instruction at pc calls the next function
// of an open-coded iterator.
func (w *walker) isIterNext(pc int) bool {
	in := w.g.at[pc]
	if in == nil || in.Op != ebpf.OpCall || in.Src != ebpf.CallKfunc {
		return false
	}
	name, err := w.kfuncName(in)
	return err == nil && (name == "bpf_iter_num_next" || name == "bpf_iter_task_vma_next")
}

// kfuncResult ends a kfunc call: R0 becomes r0 and R1 to R5 unreadable.
func kfuncResult(st *verifierState, r0 regState) {
	f := st.cur()
	f.Regs[0] = r0
	for r := 1; r <= 5; r++ {
		f.Regs[r] = notInit()
	}
}

// kfuncArgsSet checks that R1 to Rn hold something. The kernel does not
// read some of the arguments that the kfuncs here take, so an unset one is
// not judged.
func kfuncArgsSet(st *verifierState, n int) error {
	for regno := 1; regno <= n; regno++ {
		if st.cur().Regs[regno].Type == NotInit {
			return notImpl("kfunc argument R%d not set", regno)
		}
	}
	return nil
}

// scalarArg checks that Rregno holds a scalar.
func scalarArg(st *verifierState, regno int) error {
	if st.cur().Regs[regno].Type != Scalar {
		return errf(KindHelper, "R%d is not a scalar", regno)
	}
	return nil
}

// strSearch runs bpf_strnstr(s1, s2, len) or bpf_strncasestr. The kernel
// does not check either string pointer, and reads them as the kernel reads
// unsafe memory; the interpreter does the same.
func (w *walker) strSearch(st *verifierState, _ int) error {
	if err := kfuncArgsSet(st, 3); err != nil {
		return err
	}
	if err := scalarArg(st, 3); err != nil {
		return err
	}
	kfuncResult(st, unknownScalar())
	return nil
}

// copyFromUserStr runs bpf_copy_from_user_str(dst, dst__sz, unsafe_ptr,
// flags), which only a sleepable program may call. It writes up to dst__sz
// bytes at dst; the user pointer is not checked.
func (w *walker) copyFromUserStr(st *verifierState, _ int) error {
	if syscallProgram(w.p.Type) {
		// A syscall program sleeps, but no oracle program calls the kfunc
		// from one.
		return notImpl("bpf_copy_from_user_str in %v programs", w.p.Type)
	}
	if w.p.Flags&FlagSleepable == 0 {
		return errf(KindHelper, "program must be sleepable to call sleepable kfunc bpf_copy_from_user_str")
	}
	if err := kfuncArgsSet(st, 4); err != nil {
		return err
	}
	alloc := -1
	if err := w.sizeArg(st, 2, false, 1, true, &alloc); err != nil {
		return err
	}
	if err := scalarArg(st, 4); err != nil {
		return err
	}
	kfuncResult(st, unknownScalar())
	return nil
}
