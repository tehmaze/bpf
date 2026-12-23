package verifier

import (
	"slices"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
)

// percpuSection is the DATASEC of the kernel's BTF that holds the per-CPU
// variables.
const percpuSection = ".data..percpu"

// ksymAddr returns the value that an LD_IMM64 of the ksym Externs[i] loads.
//
// A typed per-CPU variable gives an address that only bpf_per_cpu_ptr and
// bpf_this_cpu_ptr can use. A weak typed variable that the kernel does not
// have loads 0. The address of a kfunc is dealt with by kfuncAddr. Of any other
// ksym the walk knows only that it is a pointer.
func (w *walker) ksymAddr(i int) (regState, error) {
	opaque := newPtr(PtrToBTFID, 0)
	opaque.BTFID = uint32(i) //nolint:gosec // an index
	if i < 0 || i >= len(w.p.Externs) || w.c.kernelBTF == nil || !w.c.since(5, 10) {
		return opaque, nil
	}
	x := &w.p.Externs[i]
	if x.Kind == ebpf.ExternKsym && !x.Typed && w.isKfunc(x.Name) {
		return w.kfuncAddr(x, opaque)
	}
	if x.Kind != ebpf.ExternKsym || !x.Typed {
		return opaque, nil
	}
	ds := w.c.kernelBTF.Datasec(percpuSection)
	if ds == nil {
		// This BTF has no variables, so a missing one means nothing.
		return opaque, nil
	}
	vars := w.c.kernelBTF.TypesByName(x.Name, btf.KindVar)
	switch {
	case len(vars) == 0 && x.Weak:
		return constScalar(0), nil
	case len(vars) != 1:
		return opaque, nil
	}
	for _, s := range ds.Secs {
		if s.Type == vars[0].ID {
			if s.Offset == 0 && !w.c.since(6, 18) {
				// Linux 6.12 and older do not find the address of the first
				// variable, fixed_percpu_data on x86, and refuse the load.
				return regState{}, notImpl("address of the per-CPU variable %s at the start of its section", x.Name)
			}
			r := newPtr(PtrToBTFID, 0)
			r.BTFID, r.BTFKernel, r.BTFPercpu = vars[0].Ref, true, true
			return r, nil
		}
	}
	return opaque, nil
}

// isKfunc reports whether name is a kernel function: one the package knows, or
// one the program calls.
func (w *walker) isKfunc(name string) bool {
	if _, ok := kfuncs[name]; ok {
		return true
	}
	return slices.ContainsFunc(w.p.Externs, func(x ebpf.Extern) bool { return x.Kind == ebpf.ExternKfunc && x.Name == name })
}

// kfuncAddr returns the address of the kfunc x, which a program tests before a
// call of a function that not every kernel has. It is 0 for a weak function
// that the kernel does not have. The address of any other is a pointer that is
// not NULL, to memory of no bytes.
func (w *walker) kfuncAddr(x *ebpf.Extern, opaque regState) (regState, error) {
	switch {
	case w.c.kernelBTF.Func(x.Name) != nil:
	case x.Weak && w.kernelHasFuncs():
		return constScalar(0), nil
	default:
		// The load fails, or this BTF has no functions and a missing one
		// means nothing.
		return opaque, nil
	}
	if !w.c.since(6, 6) {
		// Linux 6.1 refuses to load the address of a function.
		return regState{}, notImpl("address of the kfunc %s before Linux 6.6", x.Name)
	}
	r := newPtr(PtrToMem, 0)
	r.ReadOnly = true
	return r, nil
}

// kernelHasFuncs reports whether the kernel BTF describes functions at all.
func (w *walker) kernelHasFuncs() bool {
	if w.btfFuncs == nil {
		has := slices.ContainsFunc(w.c.kernelBTF.Types, func(t btf.Type) bool { return t.Kind == btf.KindFunc })
		w.btfFuncs = &has
	}
	return *w.btfFuncs
}

// percpuHelper runs bpf_per_cpu_ptr and bpf_this_cpu_ptr, and reports whether
// id is one of them.
func (w *walker) percpuHelper(st *verifierState, id int32) (bool, error) {
	name, _ := ebpf.HelperName(id)
	if name != "per_cpu_ptr" && name != "this_cpu_ptr" {
		return false, nil
	}
	f := st.cur()
	if err := st.checkRegRead(1); err != nil {
		return true, err
	}
	if name == "per_cpu_ptr" {
		// The CPU may be any value: the result is NULL for a bad one.
		if err := st.checkRegRead(2); err != nil {
			return true, err
		}
	}
	r := &f.Regs[1]
	switch r.Type {
	case Scalar, PtrToStack, PtrToCtx, PtrToMapValue:
		return true, typeMismatch(1, r, "percpu_ptr_")
	}
	if !r.BTFPercpu {
		return true, notImpl("helper %s of %s", name, typeName(r))
	}
	if c, ok := r.Var.IsConst(); !ok || c != 0 {
		return true, notImpl("helper %s of an address at a computed offset", name)
	}
	if r.Off != 0 {
		if !w.c.since(5, 15) {
			// Linux 5.10 takes it.
			return true, notImpl("helper %s of an address that was moved", name)
		}
		return true, errf(KindHelper, "R1 is an address of a per-CPU variable at offset %d, expected 0", r.Off)
	}
	res, err := w.percpuCopy(r.BTFID)
	if err != nil {
		return true, err
	}
	if name == "per_cpu_ptr" {
		res.ID = w.newID()
		if res.Type == PtrToMem {
			res.Type = PtrToMemOrNull
		} else {
			res.Type = PtrToBTFIDOrNull
		}
	}
	for i := 1; i <= 5; i++ {
		f.Regs[i] = notInit()
	}
	f.Regs[0] = res
	return true, nil
}

// percpuCopy returns a pointer to one CPU's copy of a per-CPU variable of the
// type id: a pointer to a kernel struct, or memory the size of another type.
func (w *walker) percpuCopy(id uint32) (regState, error) {
	t := w.c.kernelBTF.Strip(id)
	if t == nil {
		return regState{}, notImpl("per-CPU variable whose type does not resolve")
	}
	switch t.Kind {
	case btf.KindStruct:
		if !w.c.since(6, 6) && w.c.kernelBTF.Type(id).Kind != btf.KindStruct {
			// Linux 6.1 and older refuse to read through a typedef.
			return regState{}, notImpl("per-CPU variable of a typedef or a qualified struct before Linux 6.6")
		}
		r := newPtr(PtrToBTFID, 0)
		r.BTFID, r.BTFKernel, r.BTFCopy = t.ID, true, true
		return r, nil
	case btf.KindInt, btf.KindPtr:
		size, err := w.c.kernelBTF.Sizeof(id)
		if err != nil || size == 0 {
			return regState{}, notImpl("per-CPU variable without a size")
		}
		r := newPtr(PtrToMem, 0)
		r.MemSize = int(size)
		// Linux 5.10 lets the program write to the variable.
		r.ReadOnly = w.c.since(5, 11)
		return r, nil
	}
	return regState{}, notImpl("per-CPU variable of kind %v", t.Kind)
}
