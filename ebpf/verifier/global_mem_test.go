package verifier

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// memArg returns a program whose main function calls a global function that
// takes a pointer to pointee, tagged with tag if that is not empty.
func memArg(t *testing.T, pointee btf.Type, tag string, caller, body func(*ebpf.Assembler)) *Program {
	t.Helper()
	var main, fn ebpf.Assembler
	caller(&main)
	main.Label("out")
	main.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	fn.Label("g")
	body(&fn)
	fn.Label("out")
	fn.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	tail, err := fn.Assemble()
	if err != nil {
		t.Fatal(err)
	}
	main.Label("g")
	main.Emit(tail...)
	insns, err := main.Assemble()
	if err != nil {
		t.Fatal(err)
	}
	start := 0
	for _, in := range insns[:len(insns)-len(tail)] {
		start += in.Slots()
	}
	ts := []btf.Type{
		{},
		{Kind: btf.KindInt, Name: "int", Size: 4},
		pointee,
		{Kind: btf.KindPtr, Ref: 2},
		{Kind: btf.KindFuncProto, Ref: 1},
		{Kind: btf.KindFunc, Name: "main", Ref: 4, Linkage: btf.LinkageGlobal},
		{Kind: btf.KindFuncProto, Ref: 1, Params: []btf.Param{{Name: "p", Type: 3}}},
		{Kind: btf.KindFunc, Name: "g", Ref: 6, Linkage: btf.LinkageGlobal},
	}
	if tag != "" {
		ts = append(ts, btf.Type{Kind: btf.KindDeclTag, Name: tag, Ref: 7})
	}
	for i := range ts {
		ts[i].ID = uint32(i)
	}
	return &Program{Instructions: insns, Type: progs.TypeSchedCLS, GPL: true, Maps: testMaps(), BTF: &btf.Spec{Types: ts},
		FuncInfo: []btf.FuncInfo{{InsnOff: 0, TypeID: 5}, {InsnOff: uint32(start), TypeID: 7}}}
}

// TestGlobalMemory has a global function that takes a pointer to memory.
func TestGlobalMemory(t *testing.T) {
	word := btf.Type{Kind: btf.KindInt, Name: "u64", Size: 8}
	call := func(in ...ebpf.Instruction) func(*ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			a.Emit(in...)
			a.Call("g")
		}
	}
	fp := func(off int32) []ebpf.Instruction {
		return []ebpf.Instruction{ebpf.StDW(r10, -8, 3), ebpf.StDW(r10, -16, 3), ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, off)}
	}
	null := call(ebpf.Mov64Imm(r1, 0))
	checked := func(in ...ebpf.Instruction) func(*ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			a.Jump(ebpf.JeqImm(r1, 0, 0), "out")
			a.Emit(in...)
		}
	}
	unchecked := func(a *ebpf.Assembler) { a.Emit(ebpf.LdxDW(r0, r1, 0)) }
	nop := func(*ebpf.Assembler) {}
	// after uses the constant 3 that the caller stored at off as an offset.
	after := func(off int16) func(*ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			a.Emit(fp(-8)...)
			a.Call("g")
			a.Emit(ebpf.LdxDW(r7, r10, off), ebpf.LdMapValue(r1, 5, 0), ebpf.Add64Reg(r1, r7), ebpf.LdxB(r0, r1, 0))
		}
	}
	for _, c := range []struct {
		name         string
		pointee      btf.Type
		tag          string
		major, minor uint16
		caller, body func(*ebpf.Assembler)
		want         Kind
		unimpl, ok   bool
	}{
		{name: "stack memory", pointee: word, major: 7, minor: 3, caller: call(fp(-8)...), body: checked(ebpf.StDW(r1, 0, 1)), ok: true},
		{name: "null", pointee: word, major: 7, minor: 3, caller: null, body: checked(ebpf.LdxDW(r0, r1, 0)), ok: true},
		{name: "not checked for null", pointee: word, major: 7, minor: 3, caller: call(fp(-8)...), body: unchecked, want: KindMemAccess},
		{name: "read past the end", pointee: word, major: 7, minor: 3, caller: call(fp(-8)...), body: checked(ebpf.LdxDW(r0, r1, 1)), want: KindMemAccess},
		{name: "offset added", pointee: word, major: 7, minor: 3, caller: null, body: checked(ebpf.Add64Imm(r1, 4), ebpf.LdxW(r0, r1, 0)), ok: true},
		{name: "too little stack", pointee: word, major: 7, minor: 3, caller: call(fp(-7)...), body: nop, want: KindMemAccess},
		{name: "a number", pointee: word, major: 7, minor: 3, caller: call(ebpf.Mov64Imm(r1, 1)), body: nop, want: KindHelper},
		{name: "the context", pointee: word, major: 7, minor: 3, caller: call(), body: nop, want: KindHelper},
		{name: "slot passed", pointee: word, major: 7, minor: 3, caller: after(-8), body: nop, want: KindPointerArith},
		{name: "slot next to the one passed", pointee: word, major: 7, minor: 3, caller: after(-16), body: nop, ok: true},
		{name: "Linux 5.10", pointee: word, major: 5, minor: 10, caller: null, body: nop, want: KindHelper},
		{name: "Linux 5.13", pointee: word, major: 5, minor: 13, caller: null, body: nop, unimpl: true},
		{name: "Linux 5.15", pointee: word, major: 5, minor: 15, caller: null, body: nop, ok: true},
		{name: "nonnull", pointee: word, tag: "arg:nonnull", major: 6, minor: 12, caller: call(fp(-8)...), body: unchecked, ok: true},
		{name: "nonnull before Linux 6.8", pointee: word, tag: "arg:nonnull", major: 6, minor: 6, caller: call(fp(-8)...), body: unchecked, want: KindMemAccess},
		{name: "null for nonnull", pointee: word, tag: "arg:nonnull", major: 7, minor: 3, caller: null, body: nop, want: KindHelper},
		{name: "null for nonnull before Linux 7.2", pointee: word, tag: "arg:nonnull", major: 7, minor: 1, caller: null, body: nop, unimpl: true},
		{name: "nullable", pointee: word, tag: "arg:nullable", major: 7, minor: 3, caller: null, body: nop, want: KindHelper},
		{name: "a struct that is only declared", pointee: btf.Type{Kind: btf.KindFwd, Name: "s"}, major: 7, minor: 3, caller: null, body: nop, want: KindHelper},
		{name: "a name of the kernel", pointee: btf.Type{Kind: btf.KindStruct, Name: "bpf_dynptr", Size: 16}, major: 7, minor: 3, caller: null, body: nop, unimpl: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := Verify(memArg(t, c.pointee, c.tag, c.caller, c.body), WithKernel(bpf.KernelVersion{Major: c.major, Minor: c.minor}))
			var e *Error
			switch {
			case c.ok:
				if err != nil {
					t.Error(err)
				}
			case c.unimpl:
				if !errors.Is(err, ErrNotImplemented) {
					t.Errorf("err = %v, want not implemented", err)
				}
			case !errors.As(err, &e) || e.Kind != c.want:
				t.Errorf("err = %v, want a %v error", err, c.want)
			}
		})
	}
}

// TestGlobalMemoryNull passes null on one path and a number on the other. The
// call relies on the null, so the first path does not cover the second.
func TestGlobalMemoryNull(t *testing.T) {
	p := memArg(t, btf.Type{Kind: btf.KindInt, Name: "u64", Size: 8}, "", func(a *ebpf.Assembler) {
		a.Emit(ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.Mov64Imm(r6, 0))
		a.Jump(ebpf.JeqImm(r0, 0, 0), "one")
		a.Label("call")
		a.Emit(ebpf.Mov64Reg(r1, r6))
		a.Call("g")
		a.Jump(ebpf.JA(0), "out")
		a.Label("one")
		a.Emit(ebpf.Mov64Imm(r6, 1))
		a.Jump(ebpf.JA(0), "call")
	}, func(*ebpf.Assembler) {})
	_, err := Verify(p, WithKernel(bpf.KernelVersion{Major: 7, Minor: 3}))
	var e *Error
	if !errors.As(err, &e) || e.Kind != KindHelper {
		t.Errorf("err = %v, want a %v error", err, KindHelper)
	}
}
