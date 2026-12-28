package verifier

import (
	"strings"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// maxTraceArgs is MAX_BPF_FUNC_ARGS, the most argument slots a trampoline
// passes to a tracing program.
const maxTraceArgs = 12

// btfIntBool is the BTF_INT_BOOL encoding flag of an INT type.
const btfIntBool = 1 << 2

// traceTarget is the kernel function that a tracing or LSM program attaches
// to, as the BTF of the kernel describes it.
type traceTarget struct {
	spec *btf.Spec

	// name is the function in the kernel's BTF, such as bpf_lsm_file_open.
	name string

	// args are the type IDs of the argument slots the program reads, one
	// per 8 bytes of context: a struct passed by value in two slots has
	// its ID in both.
	args []uint32

	// param maps each slot to the parameter it belongs to, for messages;
	// nparams is the number of parameters.
	param   []int
	nparams int

	// names are the parameter names of the prototype.
	names []string

	// ret is the type ID of the return value, 0 for void.
	ret uint32

	// retSlot says that the context has the return value after the
	// arguments, as fexit, fmod_ret and lsm programs see it.
	retSlot bool

	// iter says that the program is an iterator program, whose arguments are
	// the members of its context.
	iter bool

	// rawTP says that the program is a tp_btf program, whose arguments are
	// those of a tracepoint and name is the tracepoint.
	rawTP bool
}

// The LSM hooks that BPF programs may not attach to from Linux 6.1. The
// releases before take them like any other hook.
var lsmDisabledHooks = map[string]bool{
	"getprocattr": true,
	"setprocattr": true,
	"ismaclabel":  true,
}

// lsmMaybeDisabled are hooks that some releases refuse, or return values
// outside the range the newer releases enforce, where the oracle runs do not
// show which. A program on one is not judged.
var lsmMaybeDisabled = map[string]bool{
	"vm_enough_memory":    true,
	"inode_need_killpriv": true,
	"inode_getsecurity":   true,
	"inode_listsecurity":  true,
	"inode_copy_up_xattr": true,
	"inode_xattr_skipcap": true,
	"getselfattr":         true,
	"setselfattr":         true,
	"key_getsecurity":     true,
	"audit_rule_match":    true,
}

// sleepableHook is what the oracle runs showed about a sleepable LSM program
// on one hook.
type sleepableHook struct {
	// since is the first release that accepted one.
	since bpf.KernelVersion

	// refusedBefore says that the releases before since refuse it as not
	// sleepable; without it they are not judged.
	refusedBefore bool
}

// lsmSleepableHooks are the hooks that the oracle's kernels let a sleepable
// LSM program attach to. Other hooks are not judged.
var lsmSleepableHooks = map[string]sleepableHook{
	"bprm_committed_creds": {since: bpf.KernelVersion{Major: 5, Minor: 10}},
	"file_open":            {since: bpf.KernelVersion{Major: 5, Minor: 15}},
	"bprm_check_security":  {since: bpf.KernelVersion{Major: 5, Minor: 15}, refusedBefore: true},
	"socket_connect":       {since: bpf.KernelVersion{Major: 5, Minor: 15}, refusedBefore: true},
	"inode_rename":         {since: bpf.KernelVersion{Major: 5, Minor: 15}, refusedBefore: true},
	"bpf":                  {since: bpf.KernelVersion{Major: 6, Minor: 1}},
	"inode_getattr":        {since: bpf.KernelVersion{Major: 6, Minor: 12}},
	"inode_getxattr":       {since: bpf.KernelVersion{Major: 6, Minor: 12}},
	"task_alloc":           {since: bpf.KernelVersion{Major: 6, Minor: 12}},
}

// lsmBoolHooks are the LSM hooks typed int whose value Linux 6.12 and later
// check as a bool, from 0 to 1.
var lsmBoolHooks = map[string]bool{
	"audit_rule_known": true,
}

// modifiable reports whether Linux takes an fmod_ret program on the function
// name: the oracle runs loaded one on every function whose name starts with
// security_ and on the function that the kernel keeps for its own tests. It
// takes others that are marked for error injection, which the BTF does not
// show, and refuses the rest as "not modifiable".
func modifiable(name string) bool {
	return strings.HasPrefix(name, "security_") || name == "bpf_modify_return_test"
}

// noAddress are the functions that the BTF of some release describes and that
// its kernel has no address for, so that no program attaches to them.
var noAddress = map[string]bool{"security_dump_masked_av": true}

// isTraceType reports the program types whose context and return value
// follow the BTF of the function they attach to.
func isTraceType(t progs.Type) bool {
	return t == progs.TypeTracing || t == progs.TypeLSM
}

// resolveTarget finds the attach target of a tracing or LSM program in the
// kernel's BTF and applies the checks that the kernel makes when it loads
// one: which hooks a program may attach to and which may sleep.
func resolveTarget(p *Program, c *config) (*traceTarget, error) {
	if c.kernelBTF == nil {
		return nil, need(ErrNeedKernelBTF, "%v programs without the kernel's BTF", p.Type)
	}
	if p.AttachTo == "" {
		return nil, need(ErrNeedAttachTarget, "%v program without an attach target", p.Type)
	}
	if !c.since(5, 10) {
		return nil, notImpl("%v programs before Linux 5.10", p.Type)
	}
	if !p.GPL {
		return nil, notImpl("%v programs without a GPL-compatible licence", p.Type)
	}
	for i := range p.Maps {
		if p.Maps[i].HasSpinLock {
			return nil, notImpl("%v programs with a map that holds a spin lock", p.Type)
		}
		if p.Maps[i].HasTimer {
			return nil, notImpl("%v programs with a map that holds a timer", p.Type)
		}
	}
	sleepable := p.Flags&FlagSleepable != 0
	name := p.AttachTo
	t := &traceTarget{spec: c.kernelBTF}
	switch {
	case p.Type == progs.TypeTracing && p.AttachType == progs.AttachTraceRawTP:
		if sleepable {
			return nil, notImpl("sleepable %v programs", p.AttachType)
		}
		if err := t.rawTracepoint(c.kernelBTF, name); err != nil {
			return nil, err
		}
		return t, nil
	case p.Type == progs.TypeTracing && p.AttachType == progs.AttachTraceFentry:
	case p.Type == progs.TypeTracing && p.AttachType == progs.AttachTraceFexit:
		t.retSlot = true
	case p.Type == progs.TypeTracing && p.AttachType == progs.AttachModifyReturn:
		if !modifiable(name) {
			return nil, notImpl("fmod_ret program on %s, which may not be modifiable", name)
		}
		t.retSlot = true
	case p.Type == progs.TypeTracing && p.AttachType == progs.AttachTraceIter:
		if !iterTargets[name] {
			return nil, notImpl("iterator programs for %s", name)
		}
		name = "bpf_iter_" + name
		t.iter = true
	case p.Type == progs.TypeLSM && p.AttachType == progs.AttachLSMMAC:
		if c.since(6, 1) && lsmDisabledHooks[name] {
			id := uint32(0)
			if f := c.kernelBTF.Func("bpf_lsm_" + name); f != nil {
				id = f.ID
			}
			return nil, errf(KindOther, "attach_btf_id %d points to disabled hook bpf_lsm_%s", id, name)
		}
		if lsmMaybeDisabled[name] {
			return nil, notImpl("LSM hook %s, which some releases refuse", name)
		}
		if sleepable {
			h, ok := lsmSleepableHooks[name]
			switch {
			case ok && c.since(h.since.Major, h.since.Minor):
			case ok && h.refusedBefore:
				return nil, errf(KindOther, "bpf_lsm_%s is not sleepable", name)
			default:
				return nil, notImpl("sleepable LSM program on hook %s", name)
			}
		}
		name = "bpf_lsm_" + name
		t.retSlot = true
	default:
		return nil, notImpl("%v programs of attach type %v", p.Type, p.AttachType)
	}
	if sleepable && p.Type == progs.TypeTracing {
		return nil, notImpl("sleepable %v programs", p.AttachType)
	}
	f := c.kernelBTF.Func(name)
	if f == nil || noAddress[name] {
		return nil, notImpl("attach target %s is not in the kernel's BTF", name)
	}
	proto := c.kernelBTF.Strip(f.Ref)
	if proto == nil || proto.Kind != btf.KindFuncProto {
		return nil, notImpl("attach target %s has no prototype", name)
	}
	t.name = name
	t.ret = proto.Ref
	t.nparams = len(proto.Params)
	for _, prm := range proto.Params {
		t.names = append(t.names, prm.Name)
	}
	for i, prm := range proto.Params {
		if prm.Type == 0 {
			return nil, notImpl("attach target %s is variadic", name)
		}
		pt := c.kernelBTF.Strip(prm.Type)
		if pt == nil {
			return nil, notImpl("parameter %d of %s does not resolve", i, name)
		}
		n := 1
		if (pt.Kind == btf.KindStruct || pt.Kind == btf.KindUnion) && !c.since(6, 1) {
			return nil, notImpl("parameter %d of %s is a struct, before Linux 6.1", i, name)
		}
		if (pt.Kind == btf.KindStruct || pt.Kind == btf.KindUnion) && pt.Size > 8 {
			if pt.Size > 16 {
				return nil, notImpl("parameter %d of %s is a struct of %d bytes", i, name, pt.Size)
			}
			n = 2
		}
		for range n {
			t.args = append(t.args, prm.Type)
			t.param = append(t.param, i)
		}
	}
	if len(t.args) > maxTraceArgs {
		return nil, notImpl("attach target %s has %d argument slots", name, len(t.args))
	}
	return t, nil
}

// tracingContext is the context of a tracing or LSM program: one u64 per
// argument slot of the target, and the return value after them.
type tracingContext struct {
	t *traceTarget
	c *config
}

func (tc tracingContext) Access(off, size int, write bool) (ctxAccess, bool) {
	t := tc.t
	if off < 0 || off >= maxTraceArgs*8 || write || size <= 0 || off%size != 0 {
		return ctxAccess{}, false
	}
	fail := func(format string, args ...any) (ctxAccess, bool) {
		return ctxAccess{Err: errf(KindContext, format, args...)}, false
	}
	if off%8 != 0 {
		return fail("func '%s' offset %d is not multiple of 8", t.name, off)
	}
	slot := off / 8
	var id uint32
	arg := t.nparams
	switch {
	case slot < len(t.args):
		id, arg = t.args[slot], t.param[slot]
	case slot == len(t.args) && t.retSlot:
		if t.ret == 0 {
			// The interpreter's context has no slot after the arguments
			// of a void function, so a load of it is not judged.
			return ctxAccess{Unsupported: true}, true
		}
		id = t.ret
	default:
		return fail("func '%s' doesn't have %d-th argument", t.name, arg)
	}
	typ := t.spec.Strip(id)
	if typ == nil {
		return ctxAccess{Unsupported: true}, true
	}
	switch typ.Kind {
	case btf.KindInt, btf.KindEnum, btf.KindEnum64:
		if typ.Kind == btf.KindInt && typ.Size > 8 {
			return ctxAccess{Unsupported: true}, true
		}
		return narrowSlot(size)
	case btf.KindStruct, btf.KindUnion:
		if t.rawTP {
			return tc.rawValue(arg, typ, size)
		}
		return scalarSlot(size)
	case btf.KindPtr:
	default:
		return ctxAccess{Unsupported: true}, true
	}
	// A load of 1, 2 or 4 bytes at the start of a pointer slot reads part of
	// the pointer. The oracle runs take it from Linux 5.10 up to 6.1, and
	// refuse it from 6.6.
	narrow := size != 8
	if narrow && tc.c.since(6, 6) {
		return fail("func '%s' size %d must be 8", t.name, size)
	}
	scalar := ctxAccess{Type: Scalar, Size: 8, Kernel: true}
	if narrow {
		// The interpreter's context follows the latest release and
		// refuses the load, so a program that makes it is not judged.
		scalar = ctxAccess{Unsupported: true}
	}
	if t.rawTP {
		if narrow {
			return scalar, true
		}
		return tc.rawPointer(arg, typ)
	}
	if typ.Ref == 0 {
		// A pointer to void is as good as a scalar.
		return scalar, true
	}
	to := t.spec.Strip(typ.Ref)
	if to == nil {
		return ctxAccess{Unsupported: true}, true
	}
	switch to.Kind {
	case btf.KindStruct, btf.KindUnion:
		if narrow {
			return scalar, true
		}
		// A returned pointer may be NULL or an error value, which no
		// run covers: a load through it is not judged.
		a := ctxAccess{Type: PtrToBTFID, Size: 8, BTFID: to.ID, Kernel: slot < len(t.args)}
		if slot < len(t.args) && tc.nullable(arg) {
			a.Type, a.Weak = PtrToBTFIDOrNull, !tc.strictNullable(arg)
		}
		return a, true
	case btf.KindInt:
		if narrow && to.Size == 1 {
			// The layouts take a pointer to a byte before Linux 6.1; this
			// check does not, and the runs do not say which is right.
			return ctxAccess{Unsupported: true}, true
		}
		if tc.c.since(6, 1) {
			return scalar, true
		}
		return fail("func '%s' arg%d type %s is not a struct", t.name, arg, to.Kind)
	case btf.KindVoid:
		// A pointer to const void: the releases before 6.18 have not
		// been seen to take it.
		if tc.c.since(6, 18) && !narrow {
			return scalar, true
		}
	case btf.KindPtr:
		if tc.c.since(7, 1) && !narrow {
			return scalar, true
		}
	}
	return ctxAccess{Unsupported: true}, true
}

// nullableSuffix is what the BTF of the kernel from Linux 7.0 on puts at the
// end of the name of an argument that the hook may pass as NULL.
const nullableSuffix = "__nullable"

// lsmNullableLater lists the arguments of LSM hooks that the BTF of Linux 7.0
// to 7.3 marks nullable and the BTF of the releases before does not: the
// first argument of mmap_file, which the oracle runs show can be NULL on
// every release (5.10 to 6.1 read zero through it, 6.6 to 6.19 take an
// unchecked load and oops, 7.0 and later refuse one; upstream marked it in
// 94e948b7e684). No other LSM hook argument carries the marker in those four
// releases.
var lsmNullableLater = map[string]int{"mmap_file": 0}

// nullable reports whether the pointer in a slot may be NULL, as far as
// anything shows: the BTF marks it, or a later release does.
func (tc tracingContext) nullable(arg int) bool {
	t := tc.t
	if t.iter {
		return arg > 0
	}
	if arg < len(t.names) && len(t.names[arg]) > len(nullableSuffix) && t.names[arg][len(t.names[arg])-len(nullableSuffix):] == nullableSuffix {
		return true
	}
	if tc.lsm() {
		if i, ok := lsmNullableLater[strings.TrimPrefix(t.name, "bpf_lsm_")]; ok && i == arg {
			return true
		}
	}
	return false
}

// strictNullable reports that a program has to check the pointer of an
// argument before it loads through it: the oracle runs show the releases
// from 7.0 refuse a load through an LSM hook's marked argument. Anywhere
// else the pointer is nullable without a rule that the runs back, so a load
// through it before the check is not judged.
func (tc tracingContext) strictNullable(arg int) bool {
	t := tc.t
	if t.iter {
		return true
	}
	return tc.lsm() && tc.c.since(7, 0) && arg < len(t.names) && strings.HasSuffix(t.names[arg], nullableSuffix)
}

// lsm reports whether the context is the one of an LSM hook.
func (tc tracingContext) lsm() bool { return strings.HasPrefix(tc.t.name, "bpf_lsm_") }

// narrowSlot is the load of size bytes of an argument slot that holds an
// integer or an enum: the oracle runs take 1, 2, 4 and 8 bytes at the start
// of the slot on every release from 5.10 to 7.3.
func narrowSlot(size int) (ctxAccess, bool) {
	switch size {
	case 1, 2, 4, 8:
		return ctxAccess{Type: Scalar, Size: size, Kernel: true}, true
	}
	return ctxAccess{Unsupported: true}, true
}

// scalarSlot is the load of size bytes of an argument slot that holds a
// scalar. The oracle runs show 8-byte loads only, and the interpreter's
// tracing context takes no other, so a narrower one is not judged.
func scalarSlot(size int) (ctxAccess, bool) {
	if size != 8 {
		return ctxAccess{Unsupported: true}, true
	}
	return ctxAccess{Type: Scalar, Size: 8}, true
}

// retRange returns the range the kernel enforces on what a program on the
// target returns, and false where any value goes: an fmod_ret program may
// return anything, a pointer too, on every release from 5.10 to 7.3.
func (t *traceTarget) retRange(p *Program, c *config) (retRange, bool) {
	switch {
	case p.Type == progs.TypeLSM:
		if !c.since(6, 12) || t.ret == 0 {
			return retRange{}, false
		}
		r := retRange{lo: -4095, hi: 0, sub32: true}
		if rt := t.spec.Strip(t.ret); rt != nil && rt.Kind == btf.KindInt && rt.Encoding&btfIntBool != 0 ||
			lsmBoolHooks[p.AttachTo] {
			r.lo, r.hi = 0, 1
		}
		return r, true
	case p.AttachType == progs.AttachTraceFentry, p.AttachType == progs.AttachTraceFexit:
		return retRange{lo: 0, hi: 0}, true
	case t.iter:
		return retRange{lo: 0, hi: 1}, true
	}
	return retRange{}, false
}

// rawTPDeniedHelpers are the helpers of [traceHelpers] that tp_btf programs,
// which have no trampoline, are not judged calling.
var rawTPDeniedHelpers = map[string]bool{"get_func_arg": true, "get_func_ret": true, "get_func_arg_cnt": true}

// traceHelpers are the helpers that fentry, fexit, fmod_ret, lsm and tp_btf
// programs are judged calling, with the first release that offers each to all four
// (zero: every release that judges them, Linux 5.10 on). The helper probes
// in testdata/oracle/helpers.tsv back each entry; fmod_ret programs, which
// they leave out, are offered the helpers of fentry programs. A call of another helper
// is not judged: some are offered there and still refused, such as the ones
// that may sleep, whose probe cannot tell; others take a different
// prototype in these programs, or one that the walk does not follow.
var traceHelpers = map[string]bpf.KernelVersion{
	"map_lookup_elem": {}, "map_update_elem": {}, "map_delete_elem": {},
	"map_push_elem": {}, "map_pop_elem": {}, "map_peek_elem": {},
	"map_lookup_percpu_elem": {Major: 6, Minor: 1},
	"probe_read":             {}, "probe_read_str": {},
	"probe_read_kernel": {}, "probe_read_kernel_str": {}, "probe_read_user": {}, "probe_read_user_str": {},
	"probe_write_user": {},
	"ktime_get_ns":     {}, "ktime_get_boot_ns": {}, "jiffies64": {},
	"get_current_pid_tgid": {}, "get_current_uid_gid": {}, "get_current_comm": {}, "get_current_task": {},
	"get_current_cgroup_id": {}, "get_ns_current_pid_tgid": {}, "current_task_under_cgroup": {},
	"get_smp_processor_id": {}, "get_numa_node_id": {}, "get_prandom_u32": {},
	"get_current_task_btf": {Major: 5, Minor: 15}, "task_pt_regs": {Major: 5, Minor: 15},
	"task_storage_get": {Major: 5, Minor: 15}, "task_storage_delete": {Major: 5, Minor: 15},
	"get_func_arg": {Major: 6, Minor: 1}, "get_func_ret": {Major: 6, Minor: 1}, "get_func_arg_cnt": {Major: 6, Minor: 1},
	"send_signal": {}, "send_signal_thread": {},
	"tail_call":   {},
	"per_cpu_ptr": {}, "this_cpu_ptr": {},
	"get_stackid": {}, "get_stack": {}, "perf_event_output": {},
	"loop":         {Major: 6, Minor: 1},
	"trace_printk": {}, "strncmp": {Major: 6, Minor: 1},
	"strtol": {Major: 6, Minor: 1}, "strtoul": {Major: 6, Minor: 1},
	"ringbuf_output": {}, "ringbuf_reserve": {}, "ringbuf_submit": {}, "ringbuf_discard": {}, "ringbuf_query": {},
}

// iterTargets are the kinds of objects whose iterator programs are judged.
// Such a program gets a struct bpf_iter_meta and the object, which is NULL
// in the call after the last one.
var iterTargets = map[string]bool{"bpf_prog": true, "bpf_map": true, "bpf_link": true, "task": true}

// iterHelpers are the helpers of [traceHelpers] that iterator programs are
// judged calling.
var iterHelpers = map[string]bool{
	"map_lookup_elem": true, "map_update_elem": true, "map_delete_elem": true,
	"probe_read": true, "probe_read_str": true, "probe_read_kernel": true, "probe_read_kernel_str": true,
	"probe_read_user": true, "probe_read_user_str": true,
	"ktime_get_ns": true, "ktime_get_boot_ns": true, "jiffies64": true, "get_prandom_u32": true,
	"get_current_pid_tgid": true, "get_current_uid_gid": true, "get_current_comm": true, "get_current_task": true,
	"get_smp_processor_id": true, "get_numa_node_id": true, "trace_printk": true, "task_pt_regs": true,
	"ringbuf_output": true,
}

// traceHelper reports a helper call that the rules of tracing and LSM
// programs do not cover yet.
func (w *walker) traceHelper(name string) error {
	if w.trace == nil {
		return nil
	}
	if w.offersObject(name) {
		return nil
	}
	if w.trace.iter && !iterHelpers[name] {
		return notImpl("helper %s in iterator programs", name)
	}
	if w.trace.rawTP && rawTPDeniedHelpers[name] {
		return notImpl("helper %s in tp_btf programs", name)
	}
	// A zero release is every release; [bpf.KernelVersion] reads it as the
	// latest.
	if since, ok := traceHelpers[name]; ok && (since.IsZero() || w.c.since(since.Major, since.Minor)) {
		return nil
	}
	return notImpl("helper %s in %v programs", name, w.p.Type)
}
