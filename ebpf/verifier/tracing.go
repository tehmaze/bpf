package verifier

import (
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

	// ret is the type ID of the return value, 0 for void.
	ret uint32

	// retSlot says that the context has the return value after the
	// arguments, as fexit, fmod_ret and lsm programs see it.
	retSlot bool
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
		return nil, notImpl("%v programs without the kernel's BTF", p.Type)
	}
	if p.AttachTo == "" {
		return nil, notImpl("%v program without an attach target", p.Type)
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
	}
	sleepable := p.Flags&FlagSleepable != 0
	name := p.AttachTo
	t := &traceTarget{spec: c.kernelBTF}
	switch {
	case p.Type == progs.TypeTracing && p.AttachType == progs.AttachTraceFentry:
	case p.Type == progs.TypeTracing && p.AttachType == progs.AttachTraceFexit:
		t.retSlot = true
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
	if f == nil {
		return nil, notImpl("attach target %s is not in the kernel's BTF", name)
	}
	proto := c.kernelBTF.Strip(f.Ref)
	if proto == nil || proto.Kind != btf.KindFuncProto {
		return nil, notImpl("attach target %s has no prototype", name)
	}
	t.name = name
	t.ret = proto.Ref
	t.nparams = len(proto.Params)
	for i, prm := range proto.Params {
		if prm.Type == 0 {
			return nil, notImpl("attach target %s is variadic", name)
		}
		pt := c.kernelBTF.Strip(prm.Type)
		if pt == nil {
			return nil, notImpl("parameter %d of %s does not resolve", i, name)
		}
		n := 1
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
			return scalarSlot(size)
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
	case btf.KindInt, btf.KindEnum, btf.KindEnum64, btf.KindStruct, btf.KindUnion:
		if typ.Kind == btf.KindInt && typ.Size > 8 {
			return ctxAccess{Unsupported: true}, true
		}
		return scalarSlot(size)
	case btf.KindPtr:
	default:
		return ctxAccess{Unsupported: true}, true
	}
	if size != 8 {
		return fail("func '%s' size %d must be 8", t.name, size)
	}
	if typ.Ref == 0 {
		// A pointer to void is as good as a scalar.
		return ctxAccess{Type: Scalar, Size: 8}, true
	}
	to := t.spec.Strip(typ.Ref)
	if to == nil {
		return ctxAccess{Unsupported: true}, true
	}
	switch to.Kind {
	case btf.KindStruct, btf.KindUnion:
		return ctxAccess{Type: PtrToBTFID, Size: 8, BTFID: to.ID}, true
	case btf.KindInt:
		if tc.c.since(6, 1) {
			return ctxAccess{Type: Scalar, Size: 8}, true
		}
		return fail("func '%s' arg%d type %s is not a struct", t.name, arg, to.Kind)
	case btf.KindVoid:
		// A pointer to const void: the releases before 6.18 have not
		// been seen to take it.
		if tc.c.since(6, 18) {
			return ctxAccess{Type: Scalar, Size: 8}, true
		}
	case btf.KindPtr:
		if tc.c.since(7, 1) {
			return ctxAccess{Type: Scalar, Size: 8}, true
		}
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
// target returns, and false where any value goes.
func (t *traceTarget) retRange(p *Program, c *config) (retRange, bool) {
	switch {
	case p.Type == progs.TypeLSM:
		if !c.since(6, 12) || t.ret == 0 {
			return retRange{}, false
		}
		r := retRange{lo: -4095, hi: 0, sub32: c.since(6, 18)}
		if rt := t.spec.Strip(t.ret); rt != nil && rt.Kind == btf.KindInt && rt.Encoding&btfIntBool != 0 ||
			lsmBoolHooks[p.AttachTo] {
			r.lo, r.hi = 0, 1
		}
		return r, true
	case p.AttachType == progs.AttachTraceFentry, p.AttachType == progs.AttachTraceFexit:
		// Linux 6.12 asks fentry and fexit programs to return 0; the
		// releases before and after it take any value.
		if c.since(6, 12) && !c.since(6, 18) {
			return retRange{lo: 0, hi: 0}, true
		}
	}
	return retRange{}, false
}

// traceHelpers are the helpers that fentry, fexit and lsm programs are
// judged calling, with the first release that offers each to all three
// (zero: every release that judges them, Linux 5.10 on). The helper probes
// in testdata/oracle/helpers.tsv back each entry. A call of another helper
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
	"get_current_cgroup_id": {}, "get_ns_current_pid_tgid": {},
	"get_smp_processor_id": {}, "get_numa_node_id": {}, "get_prandom_u32": {},
	"send_signal": {}, "send_signal_thread": {},
	"trace_printk": {}, "strncmp": {Major: 6, Minor: 1},
	"ringbuf_output": {}, "ringbuf_reserve": {}, "ringbuf_submit": {}, "ringbuf_discard": {}, "ringbuf_query": {},
}

// traceHelper reports a helper call that the rules of tracing and LSM
// programs do not cover yet.
func (w *walker) traceHelper(name string) error {
	if w.trace == nil {
		return nil
	}
	// A zero release is every release; [bpf.KernelVersion] reads it as the
	// latest.
	if since, ok := traceHelpers[name]; ok && (since.IsZero() || w.c.since(since.Major, since.Minor)) {
		return nil
	}
	return notImpl("helper %s in %v programs", name, w.p.Type)
}
