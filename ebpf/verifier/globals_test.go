package verifier

import (
	"errors"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// BTF type IDs of globalsBTF.
const (
	tInt      = 1
	tSkbPtr   = 3
	tVoidPtr  = 4
	fMain     = 6
	fCtx      = 8  // int g(struct __sk_buff *)
	fScalar   = 10 // int g(int)
	fVoidCtx  = 12 // int g(void *ctx __arg_ctx)
	fUntrust  = 15 // int g(void *p __arg_untrusted)
	fVoid     = 18 // void g(void)
	fStaticV  = 19 // static void g(void)
	fStaticI  = 20 // static int g(void)
	fU64Ctx   = 24 // int g(u64 *ctx __arg_ctx)
	nGlobalsT = 26
)

// globalsBTF is the BTF of the functions the tests call.
func globalsBTF() *btf.Spec {
	ts := make([]btf.Type, nGlobalsT)
	set := func(id int, t btf.Type) { t.ID = uint32(id); ts[id] = t }
	set(tInt, btf.Type{Kind: btf.KindInt, Name: "int", Size: 4})
	set(2, btf.Type{Kind: btf.KindStruct, Name: "__sk_buff"})
	set(tSkbPtr, btf.Type{Kind: btf.KindPtr, Ref: 2})
	set(tVoidPtr, btf.Type{Kind: btf.KindPtr})
	set(5, btf.Type{Kind: btf.KindFuncProto, Ref: tInt})
	set(fMain, btf.Type{Kind: btf.KindFunc, Name: "main", Ref: 5, Linkage: btf.LinkageGlobal})
	set(7, btf.Type{Kind: btf.KindFuncProto, Ref: tInt, Params: []btf.Param{{Name: "ctx", Type: tSkbPtr}}})
	set(fCtx, btf.Type{Kind: btf.KindFunc, Name: "g_ctx", Ref: 7, Linkage: btf.LinkageGlobal})
	set(9, btf.Type{Kind: btf.KindFuncProto, Ref: tInt, Params: []btf.Param{{Name: "x", Type: tInt}}})
	set(fScalar, btf.Type{Kind: btf.KindFunc, Name: "g_scalar", Ref: 9, Linkage: btf.LinkageGlobal})
	set(11, btf.Type{Kind: btf.KindFuncProto, Ref: tInt, Params: []btf.Param{{Name: "ctx", Type: tVoidPtr}}})
	set(fVoidCtx, btf.Type{Kind: btf.KindFunc, Name: "g_void_ctx", Ref: 11, Linkage: btf.LinkageGlobal})
	set(13, btf.Type{Kind: btf.KindDeclTag, Name: "arg:ctx", Ref: fVoidCtx, CompIdx: 0})
	set(14, btf.Type{Kind: btf.KindFuncProto, Ref: tInt, Params: []btf.Param{{Name: "p", Type: tVoidPtr}}})
	set(fUntrust, btf.Type{Kind: btf.KindFunc, Name: "g_untrusted", Ref: 14, Linkage: btf.LinkageGlobal})
	set(16, btf.Type{Kind: btf.KindDeclTag, Name: "arg:untrusted", Ref: fUntrust, CompIdx: 0})
	set(17, btf.Type{Kind: btf.KindFuncProto})
	set(fVoid, btf.Type{Kind: btf.KindFunc, Name: "g_void", Ref: 17, Linkage: btf.LinkageGlobal})
	set(fStaticV, btf.Type{Kind: btf.KindFunc, Name: "s_void", Ref: 17, Linkage: btf.LinkageStatic})
	set(fStaticI, btf.Type{Kind: btf.KindFunc, Name: "s_int", Ref: 5, Linkage: btf.LinkageStatic})
	set(21, btf.Type{Kind: btf.KindInt, Name: "u64", Size: 8})
	set(22, btf.Type{Kind: btf.KindPtr, Ref: 21})
	set(23, btf.Type{Kind: btf.KindFuncProto, Ref: tInt, Params: []btf.Param{{Name: "ctx", Type: 22}}})
	set(fU64Ctx, btf.Type{Kind: btf.KindFunc, Name: "g_u64_ctx", Ref: 23, Linkage: btf.LinkageGlobal})
	set(25, btf.Type{Kind: btf.KindDeclTag, Name: "arg:ctx", Ref: fU64Ctx, CompIdx: 0})
	return &btf.Spec{Types: ts}
}

// withFunc returns a socket filter program of main and one function at
// slot start, described by the BTF FUNC fn.
func withFunc(insns []ebpf.Instruction, start int, fn uint32) *Program {
	return &Program{
		Instructions: insns, Type: progs.TypeSocketFilter, GPL: true,
		BTF:      globalsBTF(),
		FuncInfo: []btf.FuncInfo{{InsnOff: 0, TypeID: fMain}, {InsnOff: uint32(start), TypeID: fn}},
	}
}

// asSyscall makes p a syscall program.
func asSyscall(p *Program) *Program {
	p.Type = progs.TypeSyscall
	return p
}

func TestGlobalFunctions(t *testing.T) {
	v := func(major, minor uint16) Option { return WithKernel(bpf.KernelVersion{Major: major, Minor: minor}) }
	// main calls the function at slot 2 with R1 as set by pre.
	call := func(pre []ebpf.Instruction, body ...ebpf.Instruction) []ebpf.Instruction {
		out := append(append([]ebpf.Instruction{}, pre...), ebpf.CallRel(1), ebpf.Exit())
		return append(out, body...)
	}
	ret0 := []ebpf.Instruction{ebpf.Mov64Imm(r0, 0), ebpf.Exit()}
	for _, tc := range []struct {
		name   string
		prog   *Program
		opts   []Option
		want   string
		unimpl bool
	}{
		{name: "context argument", prog: withFunc(call(nil, ret0...), 2, fCtx)},
		{name: "context argument moved",
			prog: withFunc(call([]ebpf.Instruction{ebpf.Add64Imm(r1, 8)}, ret0...), 3, fCtx),
			want: "dereference of modified ctx ptr R1 off=8 disallowed"},
		{name: "scalar for the context",
			prog: withFunc(call([]ebpf.Instruction{ebpf.Mov64Imm(r1, 0)}, ret0...), 3, fCtx),
			want: "arg#0 expected pointer to ctx, but got scalar"},
		// The function does not see the caller's R2.
		{name: "checked on its own",
			prog: withFunc(call([]ebpf.Instruction{ebpf.Mov64Imm(r1, 1), ebpf.Mov64Imm(r2, 5)},
				ebpf.Mov64Reg(r0, r2), ebpf.Exit()), 4, fScalar),
			want: "R2 !read_ok"},
		{name: "static before Linux 5.6",
			prog: withFunc(call([]ebpf.Instruction{ebpf.Mov64Imm(r1, 1), ebpf.Mov64Imm(r2, 5)},
				ebpf.Mov64Reg(r0, r2), ebpf.Exit()), 4, fScalar),
			opts: []Option{v(5, 4)}},
		// The caller gets an unknown scalar back, so the branch that a
		// static call would prove dead is walked.
		{name: "result unknown to the caller",
			prog: withFunc([]ebpf.Instruction{
				ebpf.CallRel(3), ebpf.JeqImm(r0, 0, 1), ebpf.Mov64Reg(r0, r5), ebpf.Exit(),
				ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
			}, 4, fCtx),
			want: "R5 !read_ok"},
		{name: "tagged void pointer before Linux 6.8", prog: withFunc(call(nil, ret0...), 2, fVoidCtx),
			opts: []Option{v(6, 6)}, want: "must point to a scalar"},
		{name: "tagged void pointer", prog: withFunc(call(nil, ret0...), 2, fVoidCtx), opts: []Option{v(6, 12)}},
		{name: "tagged u64 pointer in a socket filter", prog: withFunc(call(nil, ret0...), 2, fU64Ctx),
			opts: []Option{v(6, 12)}, unimpl: true},
		{name: "tagged u64 pointer in a syscall program", prog: asSyscall(withFunc(call(nil, ret0...), 2, fU64Ctx)),
			opts: []Option{v(6, 12)}},
		{name: "tagged void pointer in a syscall program", prog: asSyscall(withFunc(call(nil, ret0...), 2, fVoidCtx)),
			opts: []Option{v(6, 12)}},
		{name: "tagged pointer moved by a variable in a syscall program", opts: []Option{v(7, 3)},
			prog: asSyscall(withFunc(call([]ebpf.Instruction{
				ebpf.Mov64Reg(r6, r1), ebpf.CallImm(hKtime), ebpf.And64Imm(r0, 4), ebpf.Add64Reg(r6, r0), ebpf.Mov64Reg(r1, r6),
			}, ret0...), 7, fVoidCtx)),
			want: "variable ctx access var_off=(0x0; 0x4) disallowed"},
		{name: "tag the kernel does not know", prog: withFunc(call(nil, ret0...), 2, fUntrust),
			opts: []Option{v(6, 12)}, want: "arg#0 has unsupported set of tags"},
		{name: "tag the walk does not model", prog: withFunc(call(nil, ret0...), 2, fUntrust),
			opts: []Option{v(6, 18)}, unimpl: true},
		// A void function need not set R0 from Linux 7.1; the caller then
		// may not read it.
		{name: "void function before Linux 7.1",
			prog: withFunc(call(nil, ebpf.Exit()), 2, fVoid), opts: []Option{v(7, 0)}, want: "R0 !read_ok"},
		{name: "void function", prog: withFunc([]ebpf.Instruction{
			ebpf.CallRel(2), ebpf.Mov64Imm(r0, 0), ebpf.Exit(), ebpf.Exit(),
		}, 3, fVoid), opts: []Option{v(7, 1)}},
		{name: "void function result read", prog: withFunc(call(nil, ebpf.Exit()), 2, fVoid),
			opts: []Option{v(7, 1)}, want: "R0 !read_ok"},
		{name: "LD_ABS in a void function", prog: withFunc([]ebpf.Instruction{
			ebpf.Mov64Reg(r6, r1), ebpf.CallRel(2), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
			ebpf.LdAbsW(0), ebpf.Exit(),
		}, 4, fStaticV), want: "LD_ABS is only allowed in functions that return 'int'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Verify(tc.prog, tc.opts...)
			switch {
			case tc.unimpl:
				if !errors.Is(err, ErrNotImplemented) {
					t.Fatalf("got %v, want ErrNotImplemented", err)
				}
			case tc.want == "":
				if err != nil {
					t.Fatalf("rejected: %v", err)
				}
			case err == nil || !strings.Contains(err.Error(), tc.want):
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

// TestGlobalFunctionsChecked checks which global functions are walked: all
// of them before Linux 6.8, the ones a path calls from then on.
// TestPartialFuncInfo checks that func_info that leaves a subprogram out, or
// that does not fit the program, is not taken for a program without global
// functions.
func TestPartialFuncInfo(t *testing.T) {
	// The function returns its second argument, which a static call passes
	// and a global function does not see.
	insns := []ebpf.Instruction{
		ebpf.Mov64Imm(r1, 1), ebpf.Mov64Imm(r2, 0), ebpf.CallRel(1), ebpf.Exit(),
		ebpf.Mov64Reg(r0, r2), ebpf.Exit(),
	}
	full := withFunc(insns, 4, fScalar)
	for _, tc := range []struct {
		name string
		edit func(p *Program)
		opts []Option

		// want is "" for a program that is accepted.
		want string
	}{
		{name: "complete", edit: func(*Program) {}, want: "R2 !read_ok"},
		{name: "none", edit: func(p *Program) { p.BTF, p.FuncInfo = nil, nil }},
		{name: "main function only", edit: func(p *Program) { p.FuncInfo = []btf.FuncInfo{{InsnOff: 0, TypeID: fMain}} },
			want: "no record for the subprogram at 4"},
		{name: "main function only before Linux 5.6", opts: []Option{WithKernel(bpf.KernelVersion{Major: 5, Minor: 4})},
			edit: func(p *Program) { p.FuncInfo = []btf.FuncInfo{{InsnOff: 0, TypeID: fMain}} }},
		{name: "record of an extern function", want: "names the extern function g_scalar()", edit: func(p *Program) {
			p.BTF = globalsBTF()
			p.BTF.Types[fScalar].Linkage = btf.LinkageExtern
		}},
		{name: "without BTF", edit: func(p *Program) { p.BTF = nil }, want: "func_info without BTF"},
		{name: "record inside the function", want: "starts no subprogram",
			edit: func(p *Program) { p.FuncInfo = []btf.FuncInfo{{InsnOff: 5, TypeID: fScalar}} }},
		{name: "record of no function", want: "names no function",
			edit: func(p *Program) { p.FuncInfo = []btf.FuncInfo{{InsnOff: 4, TypeID: 0}} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := *full
			tc.edit(&p)
			_, err := Verify(&p, tc.opts...)
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("rejected: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("got %v, want %q", err, tc.want)
			case tc.want != "" && tc.name != "complete" && !errors.Is(err, ErrNotImplemented):
				t.Errorf("got %v, want ErrNotImplemented", err)
			}
		})
	}
}

func TestGlobalFunctionsChecked(t *testing.T) {
	// The call sits behind a branch that the walk proves is never taken,
	// and the function reads a register nothing sets.
	insns := []ebpf.Instruction{
		ebpf.Mov64Imm(r0, 0), ebpf.JeqImm(r0, 0, 1), ebpf.CallRel(1), ebpf.Exit(),
		ebpf.Mov64Reg(r0, r3), ebpf.Exit(),
	}
	for _, tc := range []struct {
		minor uint16
		ok    bool
	}{{6, false}, {12, true}} {
		_, err := Verify(withFunc(insns, 4, fCtx), WithKernel(bpf.KernelVersion{Major: 6, Minor: tc.minor}))
		if tc.ok != (err == nil) {
			t.Errorf("6.%d: got %v", tc.minor, err)
		}
	}
}
