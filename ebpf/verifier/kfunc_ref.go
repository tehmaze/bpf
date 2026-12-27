package verifier

import (
	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// The kfuncs that take and give back references to kernel objects, as the
// kernel's own tests call them from tracepoint, perf event, raw tracepoint
// and syscall programs: tasks, cgroups and cpumasks. Only the shapes that
// testdata/oracle shows are judged; an argument of another kind, such as a
// pointer without a reference, leaves the program unjudged.

// refKfuncReleases are the releases whose cells cover these kfuncs: 6.6,
// 6.12, 6.18, 6.19 and 7.0 to 7.4. What the releases in between do is not
// recorded.
var refKfuncReleases = []bpf.KernelVersion{
	{Major: 6, Minor: 6}, {Major: 6, Minor: 12}, {Major: 6, Minor: 18}, {Major: 6, Minor: 19},
	{Major: 7, Minor: 0}, {Major: 7, Minor: 1}, {Major: 7, Minor: 2}, {Major: 7, Minor: 3},
	{Major: 7, Minor: 4},
}

// refKfuncTypes are the program types of the cells and the oracle runs, with
// the first release that lets them call the kfuncs of tasks and cgroups; nil
// is none up to 7.4.
var refKfuncTypes = map[progs.Type]*bpf.KernelVersion{
	progs.TypeSchedCLS:      {Major: 6, Minor: 6},
	progs.TypeTracepoint:    {Major: 6, Minor: 12},
	progs.TypePerfEvent:     {Major: 6, Minor: 12},
	progs.TypeSyscall:       {Major: 6, Minor: 12},
	progs.TypeXDP:           {Major: 6, Minor: 12},
	progs.TypeCgroupDevice:  {Major: 6, Minor: 12},
	progs.TypeCgroupSKB:     {Major: 6, Minor: 12},
	progs.TypeCgroupSock:    {Major: 6, Minor: 12},
	progs.TypeCgroupSysctl:  {Major: 6, Minor: 12},
	progs.TypeSockOps:       {Major: 6, Minor: 18},
	progs.TypeRawTracepoint: {Major: 7},

	progs.TypeSocketFilter: nil, progs.TypeKprobe: nil, progs.TypeSchedACT: nil, progs.TypeLWTIn: nil, progs.TypeLWTXmit: nil,
	progs.TypeSKSKB: nil, progs.TypeSKMsg: nil, progs.TypeRawTracepointWritable: nil, progs.TypeFlowDissector: nil,
}

// refKfuncTarget reports whether the kernel lets the program call the kfuncs
// for objects of the struct object. Program types and releases that neither
// the cells nor the oracle cover are not judged. The kfuncs of cpumasks are
// offered to the tracing types and syscall programs alone.
func (w *walker) refKfuncTarget(object string) (allowed bool, err error) {
	from, ok := refKfuncTypes[w.p.Type]
	if !ok {
		return false, notImpl("task, cgroup and cpumask kfuncs in %v programs", w.p.Type)
	}
	if object == "bpf_cpumask" {
		switch w.p.Type {
		case progs.TypeTracepoint, progs.TypePerfEvent, progs.TypeRawTracepoint, progs.TypeSyscall:
		default:
			from = nil
		}
	}
	v := w.c.features.Kernel()
	if v.IsZero() {
		return from != nil, nil
	}
	for _, r := range refKfuncReleases {
		if v.Major == r.Major && v.Minor == r.Minor {
			return from != nil && r.AtLeast(*from), nil
		}
	}
	return false, notImpl("task, cgroup and cpumask kfuncs on Linux %d.%d", v.Major, v.Minor)
}

// currentTask runs bpf_get_current_task_btf(): R0 is a trusted pointer to the
// current struct task_struct, which is never null. The oracle runs cover the
// program types of [walker.tracesTasks]; the task programs of
// verifier_kfunc_prog_types cover syscall programs.
func (w *walker) currentTask(st *verifierState) error {
	if w.p.Type == progs.TypeSyscall {
		if _, err := w.refKfuncTarget("task_struct"); err != nil {
			return err
		}
	} else if err := w.tracesTasks("get_current_task_btf"); err != nil {
		return err
	}
	id, err := w.kernelStruct("task_struct")
	if err != nil {
		return err
	}
	p := newPtr(PtrToBTFID, 0)
	p.BTFID, p.BTFKernel, p.BTFTrusted = id, true, true
	f := st.cur()
	for r := 1; r <= 5; r++ {
		f.Regs[r] = notInit()
	}
	f.Regs[0] = p
	return nil
}

// kernelStruct returns the ID of struct name in the kernel's BTF.
func (w *walker) kernelStruct(name string) (uint32, error) {
	if w.c.kernelBTF == nil {
		return 0, need(ErrNeedKernelBTF, "struct %s without the kernel's BTF", name)
	}
	ts := w.c.kernelBTF.TypesByName(name, btf.KindStruct)
	if len(ts) != 1 {
		return 0, notImpl("struct %s is not a single type of the kernel's BTF", name)
	}
	return ts[0].ID, nil
}

// kfuncArg is what a pointer argument of a kfunc must be.
type kfuncArg uint8

const (
	// argScalar is a scalar.
	argScalar kfuncArg = iota + 1

	// argRef is a non-null pointer to the struct of the kfunc that holds
	// a reference. A kfunc that acquires a task or a cgroup also takes one
	// that the kernel keeps for the program: see [walker.refArg].
	argRef
)

// kfuncRet is what a kfunc returns.
type kfuncRet uint8

const (
	// retScalar is a scalar. The zero value is no result, which leaves R0
	// unreadable.
	retScalar kfuncRet = iota + 1

	// retRefOrNull is a new reference to the struct, or NULL.
	retRefOrNull

	// retRef is a new reference to the struct that is not NULL.
	retRef
)

// refKfunc describes a kfunc of the kind this file judges.
type refKfunc struct {
	// object is the struct the pointers point to.
	object string

	// args are the arguments, R1 on.
	args []kfuncArg

	// ret is the result.
	ret kfuncRet

	// release says the kfunc gives up the reference of its argument that
	// is a pointer.
	release bool

	// first says that the cells show the kernel refusing the kfunc where
	// it is not offered. The others are only seen allowed.
	first bool
}

// call runs a call of the kfunc.
func (k refKfunc) call(w *walker, st *verifierState, pc int) error {
	allowed, err := w.refKfuncTarget(k.object)
	if err != nil {
		return err
	}
	name, _ := w.kfuncName(w.g.at[pc])
	if !allowed {
		if k.first {
			return errf(KindHelper, "calling kernel function %s is not allowed", name)
		}
		return notImpl("kfunc %s where the kernel may refuse it", name)
	}
	id, err := w.kernelStruct(k.object)
	if err != nil {
		return err
	}
	f := st.cur()
	var ref uint32
	for i, a := range k.args {
		regno := i + 1
		if err := st.checkRegRead(regno); err != nil {
			return err
		}
		r := &f.Regs[regno]
		switch a {
		case argScalar:
			if r.Type != Scalar {
				return notImpl("kfunc %s with a pointer for a scalar", name)
			}
		case argRef:
			if err := w.refArg(st, k, name, regno, id); err != nil {
				return err
			}
			ref = r.Ref
		}
	}
	if k.release {
		st.release(ref, w.c.privileged)
	}
	var r0 regState
	switch k.ret {
	case retScalar:
		r0 = unknownScalar()
	case retRefOrNull, retRef:
		r0 = newPtr(PtrToBTFID, 0)
		r0.BTFID, r0.BTFKernel = id, true
		r0.Ref = w.newID()
		if k.ret == retRefOrNull {
			// The oracle has no program that uses the result before
			// the null check.
			r0.Type, r0.ID, r0.BTFWeak = PtrToBTFIDOrNull, r0.Ref, true
		}
		st.acquire(r0.Ref, pc)
	}
	kfuncResult(st, r0)
	return nil
}

// refArg checks the pointer in R<regno>, an argRef argument of the kfunc k,
// called name, whose struct has the ID id.
func (w *walker) refArg(st *verifierState, k refKfunc, name string, regno int, id uint32) error {
	r := &st.cur().Regs[regno]
	unjudged := notImpl("kfunc %s with R%d that is not a reference to struct %s", name, regno, k.object)
	if !kptrObject(k.object) {
		if c, ok := r.Var.IsConst(); r.Type != PtrToBTFID || !r.BTFKernel || r.BTFWalked || r.BTFWeak ||
			r.BTFID != id || r.Ref == 0 || !st.holds(r.Ref) || r.Off != 0 || !ok || c != 0 {
			return unjudged
		}
		return nil
	}
	switch r.Type {
	case Scalar, PtrToStack, PtrToMapValue, PtrToCtx:
		return errf(KindHelper, "%s R%d is %s, expected a pointer to struct %s", name, regno, typeName(r), k.object)
	case PtrToBTFID, PtrToBTFIDOrNull:
	default:
		return unjudged
	}
	if c, ok := r.Var.IsConst(); !r.BTFKernel || r.BTFWalked || r.Off != 0 || !ok || c != 0 {
		return unjudged
	}
	owned := r.Ref != 0 && st.holds(r.Ref)
	if !owned && !r.BTFUntrusted && !r.BTFTrusted {
		return unjudged
	}
	if r.Type == PtrToBTFIDOrNull {
		return errf(KindHelper, "possibly NULL pointer passed to %s R%d", name, regno)
	}
	if r.BTFID != id {
		for _, other := range []string{"task_struct", "cgroup"} {
			if o, err := w.kernelStruct(other); err == nil && o == r.BTFID {
				return errf(KindHelper, "%s R%d is a pointer to struct %s, expected struct %s", name, regno, other, k.object)
			}
		}
		return unjudged
	}
	switch {
	case owned, !k.release && (r.BTFTrusted || r.BTFGuarded):
		return nil
	case k.release:
		return errf(KindHelper, "release kernel function %s expects a pointer that holds a reference in R%d", name, regno)
	}
	return errf(KindHelper, "%s R%d must be a pointer that the kernel keeps valid", name, regno)
}

// refKfuncs are the kfuncs of this file, by name.
var refKfuncs = map[string]refKfunc{
	"bpf_task_from_pid":    {object: "task_struct", args: []kfuncArg{argScalar}, ret: retRefOrNull, first: true},
	"bpf_task_acquire":     {object: "task_struct", args: []kfuncArg{argRef}, ret: retRefOrNull, first: true},
	"bpf_task_release":     {object: "task_struct", args: []kfuncArg{argRef}, release: true, first: true},
	"bpf_cgroup_from_id":   {object: "cgroup", args: []kfuncArg{argScalar}, ret: retRefOrNull, first: true},
	"bpf_cgroup_acquire":   {object: "cgroup", args: []kfuncArg{argRef}, ret: retRefOrNull, first: true},
	"bpf_cgroup_release":   {object: "cgroup", args: []kfuncArg{argRef}, release: true, first: true},
	"bpf_cpumask_create":   {object: "bpf_cpumask", ret: retRefOrNull, first: true},
	"bpf_cpumask_acquire":  {object: "bpf_cpumask", args: []kfuncArg{argRef}, ret: retRef},
	"bpf_cpumask_release":  {object: "bpf_cpumask", args: []kfuncArg{argRef}, release: true},
	"bpf_cpumask_set_cpu":  {object: "bpf_cpumask", args: []kfuncArg{argScalar, argRef}},
	"bpf_cpumask_test_cpu": {object: "bpf_cpumask", args: []kfuncArg{argScalar, argRef}, ret: retScalar},
}

// movable reports whether a program may add a constant to r, a pointer to a
// kernel object. The releases differ in what they make of the address of a
// per-CPU variable, and no oracle run moves a pointer that holds a reference
// or that was not checked for NULL.
func (r *regState) movable() bool {
	return r.Type == PtrToBTFID && r.BTFKernel && !r.BTFPercpu && r.Ref == 0
}

// kernelObject reports whether r points to a kernel object that a helper or
// pointer arithmetic may not take without rules of their own.
func (r *regState) kernelObject() bool {
	if r.BTFWalked || r.BTFWeak || r.BTFTrusted || r.BTFUntrusted || r.BTFPercpu || r.BTFCopy {
		return true
	}
	return (r.Type == PtrToBTFID || r.Type == PtrToBTFIDOrNull) && r.BTFKernel && r.Ref != 0
}

// readsKernelObject reports whether the helper name may be given r, a pointer
// to a kernel object, as the address that it reads. The oracle runs pass the
// current task, arguments of a hook and what a load through them gives to all
// six helpers, and the other kinds to bpf_probe_read_kernel alone.
func readsKernelObject(name string, r *regState) bool {
	switch name {
	case "probe_read_kernel":
		return r.Ref == 0
	case "probe_read", "probe_read_str", "probe_read_kernel_str", "probe_read_user", "probe_read_user_str":
		return r.Ref == 0 && !r.BTFUntrusted && !r.BTFPercpu && !r.BTFCopy
	}
	return false
}
