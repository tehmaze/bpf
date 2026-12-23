package verifier

import (
	"github.com/tehmaze/bpf/ebpf/progs"
)

// The context of a syscall program is a buffer that the caller of
// BPF_PROG_TEST_RUN supplies, not a kernel struct. The oracle's verdicts
// settle the rules below, and only as far as its programs reach: they all
// access the context in four-byte words, and none reaches past 400 bytes
// into it. Whatever lies between the offsets that the kernels accepted and
// the ones they refused is left unjudged.
const (
	// syscallCtxLimit is the offset from which the kernels that take a
	// variable offset refuse an access: ctx_size=65535 in their message.
	// Every refused program of the oracle reached 65535 or beyond.
	syscallCtxLimit = 65535

	// syscallDirectEnd is the end of the furthest access through the
	// unmodified context pointer that the oracle accepted on the releases
	// before Linux 7.1: a word at offset 4.
	syscallDirectEnd = 8

	// syscallVarEnd is the end of the furthest access that the oracle
	// accepted from Linux 7.1: a word at offset 396, the last of a loop over
	// the first hundred words of the context.
	syscallVarEnd = 396 + 4

	// syscallWord is the only access size that the oracle's programs use.
	syscallWord = 4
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
//     variable, and the access may be unaligned. It must start inside the
//     buffer and end before 65535.
func (w *walker) syscallCtxAccess(regno int, r *regState, insnOff, size int, write bool, val regState, signed bool) (regState, error) {
	if signed {
		return regState{}, notImpl("sign-extending load of a syscall context")
	}
	if err := w.syscallCtxRange(regno, r, insnOff, size, true); err != nil {
		return regState{}, err
	}
	if write {
		if val.isPtr() {
			// No program of the oracle stores a pointer into the context.
			return regState{}, notImpl("a pointer stored into a syscall context")
		}
		return regState{}, nil
	}
	return loadedScalar(size, false), nil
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
		if size != syscallWord || insnOff < 0 {
			return notImpl("a %d byte access at offset %d of a syscall context", size, insnOff)
		}
		if insnOff%size != 0 {
			return errf(KindContext, "invalid bpf_context access off=%d size=%d", insnOff, size)
		}
		if insnOff+size > syscallDirectEnd {
			return notImpl("an access at offset %d of a syscall context", insnOff)
		}
		w.ctxEnd = max(w.ctxEnd, insnOff+size)
		return nil
	}
	if direct && size != syscallWord {
		return notImpl("a %d byte access of a syscall context", size)
	}
	base := int64(r.Off) + int64(insnOff)
	lo, hi := base+int64(c), base+int64(c)
	if !isConst {
		v := r.Var
		switch {
		case v.SMin < 0:
			return errf(KindContext, "R%d min value is negative, either use unsigned index or do a if (index >=0) check.", regno)
		case v.UMax >= maxVarOff:
			return errf(KindContext, "R%d unbounded memory access, make sure to bounds check any such access", regno)
		}
		lo, hi = base+v.SMin, base+int64(v.UMax)
	}
	// The kernel looks at the pointer before it adds the offset of the
	// instruction, so that an offset cannot make up for a negative one.
	if lo-int64(insnOff) < 0 {
		return errf(KindContext, "R%d min value is negative, either use unsigned index or do a if (index >=0) check.", regno)
	}
	if lo < 0 {
		return notImpl("a negative offset into a syscall context")
	}
	if hi >= syscallCtxLimit {
		return errf(KindContext, "invalid access to context, ctx_size=%d off=%d size=%d", syscallCtxLimit, hi, size)
	}
	if hi+int64(size) > syscallVarEnd {
		return notImpl("an access up to offset %d of a syscall context", hi+int64(size))
	}
	w.ctxEnd = max(w.ctxEnd, int(hi)+size)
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
	if n.Type != Scalar || !ok || size > syscallVarEnd {
		return notImpl("kfunc bpf_kfunc_call_test_mem_len_pass1 with a length that is not a small constant")
	}
	if w.c.syscallCtxVar() {
		if err := w.syscallCtxRange(1, r, 0, int(size), false); err != nil {
			return err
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
