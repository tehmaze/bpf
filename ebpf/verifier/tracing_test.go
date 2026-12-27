package verifier

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/kernel"
)

// Type IDs of kernelBTF.
const (
	ktInt       = 1
	ktU32       = 2
	ktBool      = 3
	ktFile      = 4
	ktFilePtr   = 5
	ktU32Ptr    = 6
	ktVoidPtr   = 7
	ktConstVoid = 8
	ktCVoidPtr  = 9
	ktVoidPtrP  = 10
	ktPair      = 11
	ktIntPtr    = 12
	ktU8        = 13
	ktU16       = 14
	ktU64       = 15
	ktNode      = 22
	ktNodePtr   = 23
)

// kernelBTF is a small stand-in for the vmlinux BTF of a kernel, with the
// functions the tests attach to.
func kernelBTF() *btf.Spec {
	ts := []btf.Type{{}}
	add := func(t btf.Type) uint32 {
		t.ID = uint32(len(ts))
		ts = append(ts, t)
		return t.ID
	}
	add(btf.Type{Kind: btf.KindInt, Name: "int", Size: 4, Encoding: 1, Bits: 32})
	add(btf.Type{Kind: btf.KindInt, Name: "u32", Size: 4, Bits: 32})
	add(btf.Type{Kind: btf.KindInt, Name: "_Bool", Size: 1, Encoding: btfIntBool, Bits: 8})
	add(btf.Type{Kind: btf.KindStruct, Name: "file", Size: 200})
	add(btf.Type{Kind: btf.KindPtr, Ref: ktFile})
	add(btf.Type{Kind: btf.KindPtr, Ref: ktU32})
	add(btf.Type{Kind: btf.KindPtr})
	add(btf.Type{Kind: btf.KindConst})
	add(btf.Type{Kind: btf.KindPtr, Ref: ktConstVoid})
	add(btf.Type{Kind: btf.KindPtr, Ref: ktVoidPtr})
	add(btf.Type{Kind: btf.KindStruct, Name: "pair", Size: 16})
	add(btf.Type{Kind: btf.KindPtr, Ref: ktInt})
	add(btf.Type{Kind: btf.KindInt, Name: "u8", Size: 1, Bits: 8})
	add(btf.Type{Kind: btf.KindInt, Name: "u16", Size: 2, Bits: 16})
	add(btf.Type{Kind: btf.KindInt, Name: "u64", Size: 8, Bits: 64})
	arr32 := add(btf.Type{Kind: btf.KindArray, Ref: ktU32, IndexType: ktInt, Nelems: 4})
	inner := add(btf.Type{Kind: btf.KindStruct, Name: "inner", Size: 4, Members: []btf.Member{
		{Name: "x", Type: ktU16}, {Name: "y", Type: ktU16, Offset: 16},
	}})
	arr8 := add(btf.Type{Kind: btf.KindArray, Ref: ktU8, IndexType: ktInt, Nelems: 4})
	union := add(btf.Type{Kind: btf.KindUnion, Name: "either", Size: 4, Members: []btf.Member{
		{Name: "word", Type: ktU32}, {Name: "bytes", Type: arr8},
	}})
	leaf := add(btf.Type{Kind: btf.KindStruct, Name: "leaf", Size: 8, Members: []btf.Member{
		{Name: "a", Type: ktU32}, {Name: "b", Type: ktU32, Offset: 32},
	}})
	leafPtr := add(btf.Type{Kind: btf.KindPtr, Ref: leaf})
	// struct node is 80 bytes: a hole at 29..31, padding at 76..79.
	node := add(btf.Type{Kind: btf.KindStruct, Name: "node", Size: 80})
	if node != ktNode {
		panic("kernelBTF: type IDs moved")
	}
	add(btf.Type{Kind: btf.KindPtr, Ref: node})
	ts[node].Members = []btf.Member{
		{Name: "mode", Type: ktU16},
		{Name: "flags", Type: ktU16, Offset: 16},
		{Name: "id", Type: ktU32, Offset: 32},
		{Name: "peer", Type: ktNodePtr, Offset: 64},
		{Name: "priv", Type: ktVoidPtr, Offset: 128},
		{Name: "in", Type: inner, Offset: 192},
		{Name: "small", Type: ktU8, Offset: 224},
		{Name: "big", Type: ktU64, Offset: 256},
		{Name: "arr", Type: arr32, Offset: 320},
		{Name: "lp", Type: leafPtr, Offset: 448},
		{Name: "ip", Type: ktIntPtr, Offset: 512},
		{Name: "un", Type: union, Offset: 576},
	}
	fn := func(name string, ret uint32, params ...uint32) {
		proto := btf.Type{Kind: btf.KindFuncProto, Ref: ret}
		for _, p := range params {
			proto.Params = append(proto.Params, btf.Param{Type: p})
		}
		add(btf.Type{Kind: btf.KindFunc, Name: name, Ref: add(proto)})
	}
	fn("vfs_fn", ktInt, ktFilePtr)
	fn("bpf_fentry_test9", ktInt, ktU32Ptr)
	fn("bpf_modify_return_test", ktInt, ktInt, ktIntPtr)
	fn("pair_fn", ktInt, ktPair, ktInt)
	fn("pp_fn", ktInt, ktVoidPtrP)
	fn("cvoid_fn", ktInt, ktCVoidPtr)
	fn("bpf_lsm_file_open", ktInt, ktFilePtr)
	fn("bpf_lsm_file_permission", ktInt, ktFilePtr, ktInt)
	fn("bpf_lsm_file_free_security", 0, ktFilePtr)
	fn("bpf_lsm_file_is_ok", ktBool, ktFilePtr)
	fn("bpf_lsm_audit_rule_known", ktInt, ktVoidPtr)
	fn("bpf_lsm_getprocattr", ktInt, ktVoidPtr)
	fn("bpf_lsm_socket_connect", ktInt, ktVoidPtr)
	fn("bpf_lsm_vm_enough_memory", ktInt, ktVoidPtr)
	fn("node_fn", ktInt, ktNodePtr)
	fn("bpf_lsm_inode_check", ktInt, ktNodePtr)
	proto := add(btf.Type{Kind: btf.KindFuncProto, Ref: ktInt, Params: []btf.Param{
		{Name: "file__nullable", Type: ktNodePtr}, {Name: "prot", Type: ktInt},
	}})
	add(btf.Type{Kind: btf.KindFunc, Name: "bpf_lsm_mmap_file", Ref: proto})
	fn("u8p_fn", ktInt, add(btf.Type{Kind: btf.KindPtr, Ref: ktU8}))
	fn("node_ret", ktNodePtr)
	tag := add(btf.Type{Kind: btf.KindTypeTag, Name: "user", Ref: leaf})
	tagged := add(btf.Type{Kind: btf.KindStruct, Name: "tagged", Size: 8, Members: []btf.Member{
		{Name: "p", Type: add(btf.Type{Kind: btf.KindPtr, Ref: tag})},
	}})
	fn("tag_fn", ktInt, add(btf.Type{Kind: btf.KindPtr, Ref: tagged}))
	fn("security_file_fn", ktInt, ktFilePtr)
	fn("security_dump_masked_av", ktInt, ktFilePtr)
	task := add(btf.Type{Kind: btf.KindStruct, Name: "task_struct", Size: 64})
	ts[task].Members = []btf.Member{
		{Name: "pid", Type: ktU32},
		{Name: "parent", Type: add(btf.Type{Kind: btf.KindPtr, Ref: task}), Offset: 64},
	}
	inodePtr := add(btf.Type{Kind: btf.KindPtr, Ref: add(btf.Type{Kind: btf.KindStruct, Name: "inode", Size: 64, Members: []btf.Member{{Name: "i_mode", Type: ktU16}}})})
	ts[ktFile].Members = []btf.Member{{Name: "f_inode", Type: inodePtr, Offset: 320}, {Name: "f_other", Type: inodePtr, Offset: 384}}
	bprm := add(btf.Type{Kind: btf.KindStruct, Name: "linux_binprm", Size: 80, Members: []btf.Member{
		{Name: "executable", Type: ktFilePtr, Offset: 448}, {Name: "file", Type: ktFilePtr, Offset: 512},
	}})
	fn("bpf_lsm_bprm_check_security", ktInt, add(btf.Type{Kind: btf.KindPtr, Ref: bprm}))
	fn("bpf_lsm_inode_rename", ktInt, inodePtr)
	add(btf.Type{Kind: btf.KindStruct, Name: "vm_area_struct", Size: 64, Members: []btf.Member{{Name: "vm_start", Type: ktU64}}})
	ptrTo := func(name string, size uint32, members ...btf.Member) uint32 {
		return add(btf.Type{Kind: btf.KindPtr, Ref: add(btf.Type{Kind: btf.KindStruct, Name: name, Size: size, Members: members})})
	}
	seq := ptrTo("seq_file", 64, btf.Member{Name: "count", Type: ktU64})
	meta := ptrTo("bpf_iter_meta", 24, btf.Member{Name: "seq", Type: seq}, btf.Member{Name: "other", Type: seq, Offset: 64})
	aux := ptrTo("bpf_prog_aux", 64, btf.Member{Name: "id", Type: ktU32, Offset: 256})
	fn("bpf_iter_bpf_prog", ktInt, meta, ptrTo("bpf_prog", 64, btf.Member{Name: "len", Type: ktU32, Offset: 32}, btf.Member{Name: "aux", Type: aux, Offset: 448}))
	fn("bpf_iter_bpf_map_elem", ktInt, meta)
	add(btf.Type{Kind: btf.KindStruct, Name: "pt_regs", Size: 16, Members: []btf.Member{
		{Name: "si", Type: ktU64}, {Name: "di", Type: ktU64, Offset: 64},
	}})
	taskPtr := add(btf.Type{Kind: btf.KindPtr, Ref: task})
	fn("bpf_lsm_task_free", ktInt, taskPtr)
	return &btf.Spec{Types: ts}
}

// traceCase is a tracing or LSM program and the verdict it wants on one
// kernel.
type traceCase struct {
	walkCase
	attach    progs.AttachType
	to        string
	sleepable bool
	kernel    [2]uint16
	noBTF     bool
}

func (c traceCase) program(t testing.TB) *Program {
	typ := progs.TypeTracing
	if c.attach == progs.AttachLSMMAC || c.attach == progs.AttachLSMCgroup {
		typ = progs.TypeLSM
	}
	p := &Program{Instructions: build(t, c.prog), Type: typ, AttachType: c.attach, AttachTo: c.to, GPL: true,
		Maps: append(testMaps(),
			MapSpec{Name: "stacks", Type: maps.TypeStackTrace, KeySize: 4, ValueSize: 64, MaxEntries: 4},
			MapSpec{Name: "events", Type: maps.TypePerfEventArray, KeySize: 4, ValueSize: 4, MaxEntries: 4})}
	if c.sleepable {
		p.Flags = FlagSleepable
	}
	return callbackFuncs(p)
}

func (c traceCase) options(spec *btf.Spec) []Option {
	k := c.kernel
	if k == [2]uint16{} {
		k = [2]uint16{7, 3}
	}
	opts := []Option{WithKernel(bpf.KernelVersion{Major: k[0], Minor: k[1]})}
	if !c.noBTF {
		opts = append(opts, WithKernelBTF(spec))
	}
	return opts
}

// readCtx loads size bytes of the context at off into R2 and returns 0.
func readCtx(size, off int16) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		switch size {
		case 1:
			a.Emit(ebpf.LdxB(r2, r1, off))
		case 2:
			a.Emit(ebpf.LdxH(r2, r1, off))
		case 4:
			a.Emit(ebpf.LdxW(r2, r1, off))
		default:
			a.Emit(ebpf.LdxDW(r2, r1, off))
		}
		exit0(a)
	}
}

// ret returns v.
func ret(v int32) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) { a.Emit(ebpf.Mov64Imm(r0, v), ebpf.Exit()) }
}

var (
	fentry = progs.AttachTraceFentry
	fexit  = progs.AttachTraceFexit
	lsm    = progs.AttachLSMMAC
)

func tc(name string, attach progs.AttachType, to string, prog func(a *ebpf.Assembler)) traceCase {
	return traceCase{walkCase: walkCase{name: name, prog: prog}, attach: attach, to: to}
}

func (c traceCase) on(major, minor uint16) traceCase { c.kernel = [2]uint16{major, minor}; return c }

func (c traceCase) rejects(want string, insn int, kind Kind) traceCase {
	c.want, c.insn, c.kind = want, insn, kind
	return c
}

func (c traceCase) unjudged() traceCase { c.want = "not implemented"; return c }

// needsMaps keeps an accepted program from running without its maps.
func (c traceCase) needsMaps() traceCase { c.noRun = true; return c }

func (c traceCase) sleeps() traceCase { c.sleepable = true; return c }

// strtox converts four stack bytes with helper id, and exits with 0.
func strtox(id int32) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Emit(ebpf.StDW(r10, -16, 0x31), ebpf.StDW(r10, -8, 0))
		a.Emit(strtoxCall(id, -16, 8, 10, -24)...)
		exit0(a)
	}
}

var traceCases = []traceCase{
	// The context is one u64 per argument of the target.
	tc("struct pointer argument", fentry, "vfs_fn", readCtx(8, 0)),
	tc("read through a struct pointer argument", fentry, "vfs_fn", func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxDW(r2, r1, 0), ebpf.LdxDW(r0, r2, 0), ebpf.Exit())
	}).unjudged(),
	tc("beyond the arguments", fentry, "vfs_fn", readCtx(8, 8)).
		rejects("func 'vfs_fn' doesn't have 1-th argument", 0, KindContext),
	tc("inside a slot", fentry, "vfs_fn", readCtx(4, 4)).
		rejects("func 'vfs_fn' offset 4 is not multiple of 8", 0, KindContext),
	tc("negative offset", fentry, "vfs_fn", readCtx(8, -8)).
		rejects("invalid bpf_context access off=-8 size=8", 0, KindContext),
	tc("store", fentry, "vfs_fn", ctxOp(ebpf.StDW(r1, 0, 0))).
		rejects("invalid bpf_context access off=0 size=8", 0, KindContext),
	tc("narrow pointer", fentry, "vfs_fn", readCtx(4, 0)).
		rejects("func 'vfs_fn' size 4 must be 8", 0, KindContext),
	tc("narrow pointer on 6.1", fentry, "vfs_fn", readCtx(4, 0)).on(6, 1).unjudged(),
	tc("byte of a pointer on 5.10", fentry, "vfs_fn", readCtx(1, 0)).on(5, 10).unjudged(),
	tc("narrow pointer on 6.6", fentry, "vfs_fn", readCtx(2, 0)).on(6, 6).
		rejects("func 'vfs_fn' size 2 must be 8", 0, KindContext),
	tc("narrow void pointer on 6.1", fexit, "bpf_lsm_audit_rule_known", readCtx(4, 0)).on(6, 1).unjudged(),
	tc("narrow int pointer before 6.1", fentry, "bpf_modify_return_test", readCtx(4, 8)).on(5, 15).
		rejects("arg1 type INT is not a struct", 0, KindContext),
	tc("narrow int pointer on 6.1", fentry, "bpf_modify_return_test", readCtx(4, 8)).on(6, 1).unjudged(),
	tc("narrow u32 pointer on 6.1", fentry, "bpf_fentry_test9", readCtx(4, 0)).on(6, 1).unjudged(),
	tc("narrow const void pointer", fentry, "cvoid_fn", readCtx(4, 0)).on(6, 1).unjudged(),
	tc("narrow pointer to pointer", fentry, "pp_fn", readCtx(4, 0)).on(6, 1).unjudged(),
	tc("int", fentry, "bpf_modify_return_test", readCtx(8, 0)),
	tc("narrow int", fentry, "bpf_modify_return_test", readCtx(4, 0)),
	tc("half an int", fentry, "bpf_modify_return_test", readCtx(2, 0)).on(5, 10),
	tc("byte of an int", fentry, "bpf_modify_return_test", readCtx(1, 0)).on(7, 0),
	tc("narrow return value", fexit, "vfs_fn", readCtx(4, 8)),
	tc("narrow bool return value", fexit, "bpf_lsm_file_is_ok", readCtx(1, 8)).on(6, 6),
	tc("narrow void return value", fexit, "bpf_lsm_file_free_security", readCtx(4, 8)).unjudged(),
	tc("narrow int return value of a hook", fexit, "bpf_lsm_file_open", readCtx(4, 8)),
	tc("narrow struct by value", fentry, "pair_fn", readCtx(4, 0)).unjudged(),
	tc("narrow slot after a struct", fentry, "pair_fn", readCtx(4, 16)),
	tc("narrow second slot of a struct", fentry, "pair_fn", readCtx(4, 8)).unjudged(),
	tc("signed narrow int", fentry, "bpf_modify_return_test", ctxOp(ebpf.LdxsW(r2, r1, 0))).on(6, 6).unjudged(),
	tc("int pointer before 6.1", fentry, "bpf_modify_return_test", readCtx(8, 8)).on(5, 15).
		rejects("func 'bpf_modify_return_test' arg1 type INT is not a struct", 0, KindContext),
	tc("int pointer from 6.1", fentry, "bpf_modify_return_test", readCtx(8, 8)).on(6, 1),
	tc("u32 pointer", fentry, "bpf_fentry_test9", readCtx(8, 0)).on(6, 6),
	tc("void pointer", fexit, "bpf_lsm_audit_rule_known", readCtx(8, 0)).on(5, 10),
	tc("u32 pointer byte", fentry, "bpf_fentry_test9", readCtx(1, 0)).on(6, 6).
		rejects("func 'bpf_fentry_test9' size 1 must be 8", 0, KindContext),
	tc("return value of fexit", fexit, "vfs_fn", readCtx(8, 8)),
	tc("return value of fentry", fentry, "vfs_fn", readCtx(8, 8)).
		rejects("doesn't have 1-th argument", 0, KindContext),
	tc("void return value", fexit, "bpf_lsm_file_free_security", readCtx(8, 8)).unjudged(),
	tc("second slot of a struct", fentry, "pair_fn", readCtx(8, 8)),
	tc("argument after a struct", fentry, "pair_fn", readCtx(8, 16)),
	tc("beyond a struct and an int", fentry, "pair_fn", readCtx(8, 24)).
		rejects("func 'pair_fn' doesn't have 2-th argument", 0, KindContext),
	tc("pointer to pointer from 7.1", fentry, "pp_fn", readCtx(8, 0)).on(7, 1),
	tc("pointer to pointer before 7.1", fentry, "pp_fn", readCtx(8, 0)).on(7, 0).unjudged(),
	tc("const void pointer from 6.18", fentry, "cvoid_fn", readCtx(8, 0)).on(6, 18),
	tc("const void pointer before 6.18", fentry, "cvoid_fn", readCtx(8, 0)).on(6, 12).unjudged(),

	// Return values.
	tc("fentry returns 1 on 6.12", fentry, "vfs_fn", ret(1)).on(6, 12).
		rejects("smin=1 smax=1 should have been in [0, 0]", 1, KindReturn),
	tc("fexit returns 1 on 6.12", fexit, "vfs_fn", ret(1)).on(6, 12).
		rejects("should have been in [0, 0]", 1, KindReturn),
	tc("fentry returns 1 on 6.6", fentry, "vfs_fn", ret(1)).on(6, 6).
		rejects("should have been in [0, 0]", 1, KindReturn),
	tc("fentry returns 1 on 7.3", fentry, "vfs_fn", ret(1)).on(7, 3).
		rejects("should have been in [0, 0]", 1, KindReturn),
	tc("null check of an argument", fentry, "vfs_fn", func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxDW(r2, r1, 0), ebpf.Mov64Imm(r0, 0), ebpf.JneImm(r2, 0, 1), ebpf.Mov64Imm(r0, 1), ebpf.Exit())
	}).on(6, 12).rejects("should have been in [0, 0]", 4, KindReturn),
	tc("lsm returns an errno", lsm, "file_open", ret(-1)).on(6, 12),
	tc("lsm returns 1", lsm, "file_open", ret(1)).on(6, 12).
		rejects("smin=1 smax=1 should have been in [-4095, 0]", 1, KindReturn),
	tc("lsm returns 1 before 6.12", lsm, "file_open", ret(1)).on(6, 6),
	tc("lsm returns below -4095", lsm, "file_open", ret(-4096)).on(7, 3).
		rejects("should have been in [-4095, 0]", 1, KindReturn),
	tc("lsm returns a number bounded to -4095 and 0", lsm, "file_open", boundedRet(-4095)).on(6, 12),
	tc("lsm returns a bounded number from 6.18", lsm, "file_open", boundedRet(-4095)).on(6, 18),
	tc("lsm returns a number bounded to -4096 and 0", lsm, "file_open", boundedRet(-4096)).on(6, 18).
		rejects("smin=-4096 smax=0 should have been in [-4095, 0]", 4, KindReturn),
	tc("bool hook returns 1", lsm, "file_is_ok", ret(1)).on(6, 12),
	tc("bool hook returns 2", lsm, "file_is_ok", ret(2)).on(6, 12).
		rejects("should have been in [0, 1]", 1, KindReturn),
	tc("int hook checked as a bool", lsm, "audit_rule_known", ret(-1)).on(6, 12).
		rejects("should have been in [0, 1]", 1, KindReturn),
	tc("void hook", lsm, "file_free_security", ret(5)).on(6, 12),
	tc("32-bit errno", lsm, "file_open", func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov32Imm(r0, -1), ebpf.Exit())
	}).on(6, 12),
	tc("no result", lsm, "file_open", func(a *ebpf.Assembler) { a.Emit(ebpf.Exit()) }).
		rejects("R0 !read_ok", 0, KindUninit),
	tc("no result of a void hook", lsm, "file_free_security", func(a *ebpf.Assembler) { a.Emit(ebpf.Exit()) }),

	// Tail calls.
	tc("tail call", fentry, "vfs_fn", tailTo(ret(0))).needsMaps(),
	tc("tail call", lsm, "file_open", tailTo(ret(0))).needsMaps(),
	tc("returns 1 after a tail call", fexit, "vfs_fn", tailTo(ret(1))).
		rejects("should have been in [0, 0]", 5, KindReturn),
	tc("no result after a tail call", fentry, "vfs_fn", tailTo(func(a *ebpf.Assembler) { a.Emit(ebpf.Exit()) })).
		rejects("R0 !read_ok", 4, KindUninit),

	// Stacks, events and loops.
	tc("stack id", fentry, "vfs_fn", stackID(6)).needsMaps(),
	tc("stack id", lsm, "file_open", stackID(6)).needsMaps(),
	tc("stack id in an array", fentry, "vfs_fn", stackID(0)).
		rejects("cannot pass map_type", 3, KindHelper),
	tc("stack in a buffer that is not set", fentry, "vfs_fn", getStack(ret(0))).needsMaps(),
	tc("stack in a buffer that is not set, on 5.15", fentry, "vfs_fn", getStack(ret(0))).on(5, 15).
		rejects("invalid indirect read from stack", 4, KindUninit),
	tc("stack in a buffer that is not set, on 5.15", lsm, "file_open", getStack(ret(0))).on(5, 15).
		rejects("invalid indirect read from stack", 4, KindUninit),
	tc("event", fexit, "vfs_fn", sendEvent(7)).needsMaps(),
	tc("event", lsm, "file_open", sendEvent(7)).needsMaps(),
	tc("event to a stack map", lsm, "file_open", sendEvent(6)).
		rejects("cannot pass map_type", 6, KindHelper),
	tc("loop that reads an argument", fentry, "vfs_fn", loopOverCtx(0, 0)).needsMaps(),
	tc("loop that reads an argument", lsm, "file_open", loopOverCtx(0, 1)).needsMaps(),
	tc("loop past the arguments", fentry, "vfs_fn", loopOverCtx(16, 0)).
		rejects("doesn't have", 11, KindContext),
	tc("loop that returns 2", fexit, "vfs_fn", loopOverCtx(0, 2)).
		rejects("At callback return", 13, KindReturn),
	tc("loop on 6.1", fentry, "vfs_fn", loopOverCtx(0, 0)).on(6, 1),

	// Attach targets.
	tc("disabled hook", lsm, "getprocattr", ret(0)).on(6, 1).
		rejects("points to disabled hook bpf_lsm_getprocattr", -1, KindOther),
	tc("disabled hook before 6.1", lsm, "getprocattr", ret(0)).on(5, 15),
	tc("hook that later releases refuse", lsm, "vm_enough_memory", ret(0)).unjudged(),
	tc("sleepable hook", lsm, "socket_connect", ret(0)).on(5, 15).sleeps(),
	tc("hook not sleepable yet", lsm, "socket_connect", ret(0)).on(5, 10).sleeps().
		rejects("bpf_lsm_socket_connect is not sleepable", -1, KindOther),
	tc("hook not known to sleep", lsm, "file_permission", ret(0)).sleeps().unjudged(),
	tc("sleepable fentry", fentry, "vfs_fn", ret(0)).sleeps().unjudged(),
	tc("target not in the BTF", fentry, "no_such_fn", ret(0)).unjudged(),
	tc("no target", fentry, "", ret(0)).unjudged(),
	tc("lsm_cgroup", progs.AttachLSMCgroup, "file_open", ret(0)).unjudged(),
	tc("before 5.10", fentry, "vfs_fn", ret(0)).on(5, 4).unjudged(),

	// Calls.
	tc("helper on the list", fentry, "vfs_fn", func(a *ebpf.Assembler) {
		a.Emit(ebpf.CallImm(hKtime))
		exit0(a)
	}),
	tc("helper the probes added", lsm, "file_open", func(a *ebpf.Assembler) {
		a.Emit(ebpf.CallImm(ebpf.HelperJiffies64))
		exit0(a)
	}).on(5, 10),
	tc("helper before the release that offers it", fentry, "vfs_fn", func(a *ebpf.Assembler) {
		a.Emit(ebpf.CallImm(ebpf.HelperStrncmp))
		exit0(a)
	}).on(5, 15).rejects("invalid func strncmp#182", 0, KindUnsupported),
	tc("strtol before 6.1", fentry, "vfs_fn", strtox(hStrtol)).on(5, 15).unjudged(),
	tc("strtol from 6.1", fentry, "vfs_fn", strtox(hStrtol)).on(6, 1),
	tc("strtoul from 6.1 in fexit", fexit, "vfs_fn", strtox(hStrtoul)).on(6, 1),
	tc("strtoul from 6.1 in lsm", lsm, "file_open", strtox(hStrtoul)).on(6, 1),
	tc("sysctl helper", fentry, "vfs_fn", func(a *ebpf.Assembler) {
		a.Emit(ebpf.CallImm(hSysctlGetName))
		exit0(a)
	}).unjudged(),
	tc("helper off the list", fentry, "vfs_fn", func(a *ebpf.Assembler) {
		a.Emit(ebpf.CallImm(hSkbLoadBytes))
		exit0(a)
	}).unjudged(),
	tc("iterator that is not destroyed", fentry, "vfs_fn", func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -8), ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r3, 1),
			kcall(kIterNew))
		exit0(a)
	}).rejects("Unreleased reference", 6, KindHelper),
	tc("other kfunc", fentry, "vfs_fn", func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -16), kcall(kDynSize))
		exit0(a)
	}).unjudged(),
}

func TestTracing(t *testing.T) {
	spec := kernelBTF()
	for _, c := range traceCases {
		t.Run(c.attach.String()+"/"+c.name, func(t *testing.T) {
			c.opts = c.options(spec)
			p := c.program(t)
			p.Externs = testExterns
			checkWalk(t, c.walkCase, p)
		})
	}
}

func TestTracingNeedsKernelBTF(t *testing.T) {
	c := tc("no kernel BTF", fentry, "vfs_fn", ret(0))
	c.noBTF = true
	_, err := Verify(c.program(t), c.options(nil)...)
	if !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("got %v, want ErrNotImplemented", err)
	}
}

func TestTracingNotJudged(t *testing.T) {
	spec := kernelBTF()
	base := tc("", fentry, "vfs_fn", ret(0))
	for name, edit := range map[string]func(p *Program){
		"licence": func(p *Program) { p.GPL = false },
		"spin lock": func(p *Program) {
			p.Maps = []MapSpec{{Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1, HasSpinLock: true}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := base.program(t)
			edit(p)
			if _, err := Verify(p, base.options(spec)...); !errors.Is(err, ErrNotImplemented) {
				t.Fatalf("got %v, want ErrNotImplemented", err)
			}
		})
	}
}

// TestTracingRuns runs the accepted fentry, fexit and lsm programs on the
// interpreter with arguments that point nowhere, including NULL: none may
// touch memory outside its bounds. A load that finds no memory reads zero
// in these programs.
func TestTracingRuns(t *testing.T) {
	spec := kernelBTF()
	ran := 0
	for _, c := range append(append([]traceCase{}, traceCases...), btfCases...) {
		if c.want != "" || c.noRun {
			continue
		}
		p := c.program(t)
		p.Externs = testExterns
		if _, err := Verify(p, c.options(spec)...); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		k := c.kernel
		if k == [2]uint16{} {
			k = [2]uint16{7, 3}
		}
		target, err := resolveTarget(p, &config{kernelBTF: spec, features: kernel.Mainline(bpf.KernelVersion{Major: k[0], Minor: k[1]})})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		vm, err := ebpf.New(p.Instructions, ebpf.WithProgramType(p.Type),
			ebpf.WithKernel(bpf.KernelVersion{Major: k[0], Minor: k[1]}))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		name := c.to
		for _, arg := range []uint64{0, 8, 0x9e3779b97f4a7c15, 1<<64 - 8} {
			args := make([]uint64, len(target.args))
			for i := range args {
				args[i] = arg
			}
			tctx, err := ctx.NewTracingFunc(spec, c.attach, name, args...)
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			if _, err := vm.RunContext(tctx, nil); errors.Is(err, bpf.ErrOutOfBounds) {
				t.Fatalf("%s: accepted program faulted with argument %#x: %v", c.name, arg, err)
			}
		}
		ran++
	}
	if ran == 0 {
		t.Fatal("no program ran")
	}
}

// stackID calls bpf_get_stackid with map m and returns 0.
func stackID(m int32) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapFD(r2, m), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(ebpf.HelperGetStackID))
		ret(0)(a)
	}
}

// getStack calls bpf_get_stack for the 64 bytes at fp-64, which are not set,
// and goes on with rest.
func getStack(rest func(a *ebpf.Assembler)) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -64), ebpf.Mov64Imm(r3, 64), ebpf.Mov64Imm(r4, 0),
			ebpf.CallImm(ebpf.HelperGetStack))
		rest(a)
	}
}

// sendEvent calls bpf_perf_event_output with map m and returns 0.
func sendEvent(m int32) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapFD(r2, m), ebpf.Mov64Imm(r3, 0), ebpf.LdMapValue(r4, 5, 0), ebpf.Mov64Imm(r5, 8),
			ebpf.CallImm(ebpf.HelperPerfEventOutput))
		ret(0)(a)
	}
}

// loopOverCtx runs bpf_loop with a callback that reads the context at off and
// returns result.
func loopOverCtx(off int16, result int32) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Emit(ebpf.StxDW(r10, r1, -8), ebpf.Mov64Imm(r1, 4))
		a.LdFunc(r2, "cb")
		a.Emit(ebpf.Mov64Reg(r3, r10), ebpf.Add64Imm(r3, -8), ebpf.Mov64Imm(r4, 0), ebpf.CallImm(ebpf.HelperLoop))
		ret(0)(a)
		a.Label("cb")
		a.Emit(ebpf.LdxDW(r1, r2, 0), ebpf.LdxDW(r1, r1, off), ebpf.Mov64Imm(r0, result), ebpf.Exit())
	}
}

// tailTo makes a tail call and goes on with rest when it fails.
func tailTo(rest func(a *ebpf.Assembler)) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapFD(r2, 4), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(hTailCall))
		rest(a)
	}
}

// boundedRet returns a number from lo to 0, or 0 where it is not.
func boundedRet(lo int32) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Emit(ebpf.CallImm(hKtime))
		a.Jump(ebpf.JsltImm(r0, lo, 0), "zero")
		a.Jump(ebpf.JsgtImm(r0, 0, 0), "zero")
		a.Emit(ebpf.Mov64Reg(r1, r0), ebpf.Exit())
		a.Label("zero")
		exit0(a)
	}
}
