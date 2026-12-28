package verifier

import (
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

const tpBTF = progs.AttachTraceRawTP

// tracepointBTF is kernelBTF with the typedefs of some tracepoints. Their
// names are those of real tracepoints where the case needs what the runs
// showed for them.
func tracepointBTF() *btf.Spec {
	spec := kernelBTF()
	add := func(t btf.Type) uint32 {
		t.ID = uint32(len(spec.Types))
		spec.Types = append(spec.Types, t)
		return t.ID
	}
	tp := func(name string, params ...uint32) {
		proto := btf.Type{Kind: btf.KindFuncProto}
		for _, p := range append([]uint32{ktVoidPtr}, params...) {
			proto.Params = append(proto.Params, btf.Param{Type: p})
		}
		add(btf.Type{Kind: btf.KindTypedef, Name: rawTPTypedef + name, Ref: add(btf.Type{Kind: btf.KindPtr, Ref: add(proto)})})
	}
	tp("sched_switch", ktU32, ktNodePtr, ktNodePtr)
	tp("kfree_skb", ktNodePtr, ktVoidPtr, ktInt, ktNodePtr)
	tp("signal_generate", ktInt, ktNodePtr, ktNodePtr)
	tp("neigh_create", ktNodePtr, ktNodePtr, ktVoidPtr, ktNodePtr)
	tp("own_event", ktNodePtr)
	tp("netfs_folioq", ktNodePtr)
	cint := add(btf.Type{Kind: btf.KindConst, Ref: ktInt})
	fptr := add(btf.Type{Kind: btf.KindPtr, Ref: add(btf.Type{Kind: btf.KindFuncProto})})
	tp("pointers", add(btf.Type{Kind: btf.KindPtr, Ref: ktU8}), add(btf.Type{Kind: btf.KindPtr, Ref: cint}),
		ktCVoidPtr, ktVoidPtrP, fptr,
		add(btf.Type{Kind: btf.KindPtr, Ref: add(btf.Type{Kind: btf.KindTypedef, Name: "__u8", Ref: ktU8})}))
	tp("by_value", ktPair)
	tp("by_value8", add(btf.Type{Kind: btf.KindUnion, Name: "state", Size: 4}), add(btf.Type{Kind: btf.KindStruct, Name: "uid", Size: 4}))
	return spec
}

// readArg loads the pointer of an argument slot and a member of the node it
// points to, after a null check of it when check is set.
func readArg(slot int16, check bool) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxDW(r2, r1, 8*slot))
		if check {
			a.Jump(ebpf.JeqImm(r2, 0, 0), "out")
		}
		a.Emit(ebpf.LdxW(r3, r2, 4))
		a.Label("out")
		exit0(a)
	}
}

var tracepointCases = []traceCase{
	tc("argument", tpBTF, "sched_switch", readArg(1, false)),
	tc("argument on 5.10", tpBTF, "sched_switch", readArg(2, false)).on(5, 10),
	tc("before 5.10", tpBTF, "sched_switch", ret(0)).on(5, 4).unjudged(),
	tc("beyond the arguments", tpBTF, "sched_switch", readCtx(8, 24)).
		rejects("doesn't have", 0, KindContext),
	tc("half a pointer", tpBTF, "sched_switch", readCtx(4, 8)).
		rejects("func 'sched_switch' size 4 must be 8", 0, KindContext),
	tc("returns a number", tpBTF, "sched_switch", ret(5)),
	tc("tracepoint the BTF lacks", tpBTF, "no_such_event", ret(0)).unjudged(),
	tc("sleepable", tpBTF, "sched_switch", ret(0)).sleeps().unjudged(),
	tc("struct by value of 16 bytes", tpBTF, "by_value", ret(0)).unjudged(),
	tc("union by value", tpBTF, "by_value8", readCtx(8, 0)).on(6, 12).
		rejects("arg0 'state' has type UNION", 0, KindContext),
	tc("union by value on 6.18", tpBTF, "by_value8", readCtx(8, 0)).on(6, 18),
	tc("union by value on 6.14", tpBTF, "by_value8", readCtx(8, 0)).on(6, 14).unjudged(),
	tc("struct by value", tpBTF, "by_value8", readCtx(8, 8)),

	// Arguments that may be NULL or hold an error number.
	tc("nullable argument on 6.6", tpBTF, "kfree_skb", readArg(3, false)).on(6, 6),
	tc("nullable argument", tpBTF, "kfree_skb", readArg(3, false)).on(6, 12).
		rejects("invalid mem access 'ptr_or_null_'", 1, KindMemAccess),
	tc("nullable argument on 7.4", tpBTF, "kfree_skb", readArg(3, false)).on(7, 4).
		rejects("invalid mem access 'ptr_or_null_'", 1, KindMemAccess),
	tc("nullable argument after its check", tpBTF, "kfree_skb", readArg(3, true)),
	tc("other argument of the same tracepoint", tpBTF, "kfree_skb", readArg(0, false)),
	tc("error number", tpBTF, "signal_generate", readArg(1, false)).on(6, 18).
		rejects("invalid mem access 'scalar'", 1, KindMemAccess),
	tc("error number on 7.0", tpBTF, "signal_generate", readArg(1, false)).on(7, 0),
	tc("measured releases that disagree around it", tpBTF, "netfs_folioq", readArg(0, false)).on(6, 15).unjudged(),
	tc("untrusted argument", tpBTF, "neigh_create", readArg(3, false)).on(7, 4),
	tc("tracepoint that was not measured", tpBTF, "own_event", readArg(0, false)).unjudged(),
	tc("tracepoint that was not measured, checked", tpBTF, "own_event", readArg(0, true)),
	tc("tracepoint that was not measured, on 6.6", tpBTF, "own_event", readArg(0, false)).on(6, 6),

	// Pointers to other things than structs.
	tc("byte pointer on 5.10", tpBTF, "pointers", readCtx(8, 0)).on(5, 10),
	tc("named byte pointer on 5.15", tpBTF, "pointers", readCtx(8, 40)).on(5, 15).
		rejects("arg5 type INT is not a struct", 0, KindContext),
	tc("named byte pointer on 6.1", tpBTF, "pointers", readCtx(8, 40)).on(6, 1),
	tc("int pointer on 5.15", tpBTF, "pointers", readCtx(8, 8)).on(5, 15).
		rejects("func 'pointers' arg1 type INT is not a struct", 0, KindContext),
	tc("int pointer on 6.1", tpBTF, "pointers", readCtx(8, 8)).on(6, 1),
	tc("const void pointer on 6.12", tpBTF, "pointers", readCtx(8, 16)).on(6, 12).
		rejects("arg2 type UNKNOWN is not a struct", 0, KindContext),
	tc("const void pointer on 6.18", tpBTF, "pointers", readCtx(8, 16)).on(6, 18),
	tc("pointer to pointer on 7.0", tpBTF, "pointers", readCtx(8, 24)).on(7, 0).
		rejects("arg3 type PTR is not a struct", 0, KindContext),
	tc("pointer to pointer on 7.1", tpBTF, "pointers", readCtx(8, 24)).on(7, 1),
	tc("function pointer on 7.0", tpBTF, "pointers", readCtx(8, 32)).on(7, 0).
		rejects("arg4 type FUNC_PROTO is not a struct", 0, KindContext),
	tc("function pointer on 7.1", tpBTF, "pointers", readCtx(8, 32)).on(7, 1),

	// Helpers.
	tc("helper", tpBTF, "sched_switch", func(a *ebpf.Assembler) {
		a.Emit(ebpf.CallImm(hKtime))
		exit0(a)
	}),
	tc("trampoline helper", tpBTF, "sched_switch", func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r2, 0), ebpf.Mov64Reg(r3, r10), ebpf.Add64Imm(r3, -8),
			ebpf.CallImm(ebpf.HelperGetFuncArg))
		exit0(a)
	}).unjudged(),
}

func TestTracepoints(t *testing.T) {
	spec := tracepointBTF()
	for _, c := range tracepointCases {
		t.Run(c.name, func(t *testing.T) {
			c.opts = c.options(spec)
			p := c.program(t)
			p.Externs = testExterns
			checkWalk(t, c.walkCase, p)
		})
	}
}

func TestTracepointNullness(t *testing.T) {
	at := func(major, minor uint16) bpf.KernelVersion { return bpf.KernelVersion{Major: major, Minor: minor} }
	for _, c := range []struct {
		v    bpf.KernelVersion
		name string
		arg  int
		want rawTPNull
	}{
		{at(6, 6), "kfree_skb", 3, rawTPNonNull},
		{at(6, 12), "kfree_skb", 3, rawTPCheck},
		{at(7, 9), "kfree_skb", 3, rawTPCheck},
		{bpf.KernelVersion{}, "signal_generate", 1, rawTPScalar},
		{at(6, 14), "signal_generate", 1, rawTPScalar},
		{at(6, 14), "netfs_folioq", 0, rawTPUnsure},
		{at(7, 0), "signal_generate", 1, rawTPNonNull},
		{at(7, 3), "neigh_create", 3, rawTPUntrusted},
		{at(7, 3), "sched_switch", 1, rawTPNonNull},
		{at(7, 3), "own_event", 0, rawTPUnsure},
		{at(6, 6), "own_event", 0, rawTPNonNull},
	} {
		if got := rawTPNullness(c.v, c.name, c.arg); got != c.want {
			t.Errorf("%v %s %d: got %d, want %d", c.v, c.name, c.arg, got, c.want)
		}
	}
	for arg, col := range rawTPArgs {
		if len(col) != len(rawTPReleases) || !rawTPNames()[arg.name] {
			t.Errorf("%v: bad entry %q", arg, col)
		}
	}
}
