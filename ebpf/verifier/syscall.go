package verifier

import (
	"github.com/tehmaze/bpf/ebpf/progs"
)

// The context of a syscall program is a buffer that the caller of
// BPF_PROG_TEST_RUN supplies, not a kernel struct. Any of its bytes can be
// read and written, and a load gives an unknown number.
const (
	// syscallCtxLimit is the end of the furthest access that the kernels
	// which take a variable offset allow.
	syscallCtxLimit = 65535

	// syscallMemLenEnd is the end of the furthest access that the oracle has
	// for bpf_kfunc_call_test_mem_len_pass1.
	syscallMemLenEnd = 400
)

// syscallCtxVar reports whether the target kernel lets a syscall program
// reach its context through a modified or variable pointer, and pass it to
// helpers as memory. Linux 7.1 did; earlier releases refuse both.
func (c *config) syscallCtxVar() bool { return c.since(7, 1) }

// syscallCtxAccess judges a load or store of size bytes through the context
// pointer in R<regno> plus insnOff in a syscall program:
//
//   - before Linux 7.1 only the unmodified pointer reaches the context, at
//     an offset that is a multiple of the size;
//   - from Linux 7.1 the pointer may be moved by a constant or by a bounded
//     variable, and the access may be unaligned. The pointer itself may not
//     lie before the buffer, and the access must end by syscallCtxLimit.
func (w *walker) syscallCtxAccess(regno int, r *regState, insnOff, size int, write bool, val regState, signed bool) (regState, error) {
	if err := w.syscallCtxRange(regno, r, insnOff, size, true); err != nil {
		return regState{}, err
	}
	if write {
		if val.isPtr() && !w.c.privileged {
			return regState{}, notImpl("a pointer stored into a syscall context by an unprivileged program")
		}
		switch val.Type {
		case NotInit, Scalar, PtrToStack, PtrToCtx, PtrToMapValue, PtrToMapValueOrNull, ConstPtrToMap:
		default:
			return regState{}, notImpl("%s stored into a syscall context", typeName(&val))
		}
		return regState{}, nil
	}
	return loadedScalar(size, signed), nil
}

// syscallCtxRange checks the bytes [off, off+size) that the pointer in r
// plus insnOff may reach in the context buffer. direct is set for a load
// or store, which unlike a helper argument needs the pointer unmodified on
// the releases before Linux 7.1.
func (w *walker) syscallCtxRange(regno int, r *regState, insnOff, size int, direct bool) error {
	c, isConst := r.Var.IsConst()
	if !w.c.syscallCtxVar() {
		if !direct {
			return typeMismatch(regno, r, "fp, pkt, pkt_meta, map_key, map_value, mem, buf")
		}
		if !isConst {
			return errf(KindContext, "variable ctx access var_off=%s disallowed", r.Var.Var)
		}
		if r.Off != 0 || c != 0 {
			return errf(KindContext, "dereference of modified ctx ptr R%d off=%d disallowed", regno, int64(r.Off)+int64(c))
		}
		if insnOff < 0 || insnOff%size != 0 {
			return errf(KindContext, "invalid bpf_context access off=%d size=%d", insnOff, size)
		}
		w.ctxEnd = max(w.ctxEnd, insnOff+size)
		return nil
	}
	lo, hi := int64(r.Off)+int64(c), int64(r.Off)+int64(c)
	if !isConst {
		v := r.Var
		switch {
		case v.SMin < 0:
			return errf(KindContext, "R%d min value is negative, either use unsigned index or do a if (index >=0) check.", regno)
		case v.UMax >= maxVarOff:
			return errf(KindContext, "R%d unbounded memory access, make sure to bounds check any such access", regno)
		}
		lo, hi = int64(r.Off)+v.SMin, int64(r.Off)+int64(v.UMax)
	}
	// The kernel looks at the pointer before it adds the offset of the
	// instruction, so that an offset cannot make up for a negative one.
	if lo < 0 {
		return errf(KindContext, "R%d min value is negative, either use unsigned index or do a if (index >=0) check.", regno)
	}
	if lo+int64(insnOff) < 0 {
		return errf(KindContext, "R%d min value is outside of the allowed memory range", regno)
	}
	if end := hi + int64(insnOff) + int64(size); end > syscallCtxLimit {
		return errf(KindContext, "invalid access to context, ctx_size=%d off=%d size=%d", syscallCtxLimit, hi+int64(insnOff), size)
	}
	w.ctxEnd = max(w.ctxEnd, int(hi)+insnOff+size)
	return nil
}

// syscallHelperMem judges a helper's access of size bytes through the
// context pointer in R<regno> from a syscall program. Only Linux 7.1 and
// later take a context pointer for a memory argument.
func (w *walker) syscallHelperMem(regno int, r *regState, size int) error {
	return w.syscallCtxRange(regno, r, 0, size, false)
}

// syscallProgram reports whether t is the syscall program type.
func syscallProgram(t progs.Type) bool { return t == progs.TypeSyscall }

// syscallMemLen runs bpf_kfunc_call_test_mem_len_pass1(mem, len__sz) from a
// syscall program, with the context as the memory. The oracle passed the
// context moved by a constant or a variable, and unmoved with a length of
// zero; from Linux 7.1 the range rules of syscallCtxRange apply, before it a
// moved pointer is refused. Memory of any other kind is not judged.
func (w *walker) syscallMemLen(st *verifierState, _ int) error {
	if !syscallProgram(w.p.Type) {
		return notImpl("kfunc bpf_kfunc_call_test_mem_len_pass1 in %v programs", w.p.Type)
	}
	if err := kfuncArgsSet(st, 2); err != nil {
		return err
	}
	f := st.cur()
	r, n := &f.Regs[1], &f.Regs[2]
	if r.Type != PtrToCtx {
		return notImpl("kfunc bpf_kfunc_call_test_mem_len_pass1 with %s memory", typeName(r))
	}
	size, ok := n.Var.IsConst()
	if n.Type != Scalar || !ok || size > syscallMemLenEnd {
		return notImpl("kfunc bpf_kfunc_call_test_mem_len_pass1 with a length that is not a small constant")
	}
	if w.c.syscallCtxVar() {
		if err := w.syscallCtxRange(1, r, 0, int(size), false); err != nil {
			return err
		}
		if int64(r.Off)+int64(r.Var.UMax)+int64(size) > syscallMemLenEnd {
			return notImpl("kfunc bpf_kfunc_call_test_mem_len_pass1 past offset %d of the context", syscallMemLenEnd)
		}
	} else {
		if r.Off != 0 {
			return errf(KindContext, "dereference of modified ctx ptr R1 off=%d disallowed", r.Off)
		}
		if c, isConst := r.Var.IsConst(); !isConst {
			return errf(KindContext, "variable ctx access var_off=%s disallowed", r.Var.Var)
		} else if c != 0 {
			return errf(KindContext, "dereference of modified ctx ptr R1 off=%d disallowed", c)
		}
		if size != 0 {
			return notImpl("kfunc bpf_kfunc_call_test_mem_len_pass1 on the unmoved context before Linux 7.1")
		}
	}
	kfuncResult(st, unknownScalar())
	return nil
}
