//go:build linux

package loadcheck

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
	"github.com/tehmaze/bpf/kernel"
)

// TestOracleTailCall makes tail calls from the programs that a trampoline
// runs, and from a classifier to compare with.
func TestOracleTailCall(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	if !k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 10}) {
		t.Skipf("needs Linux 5.10, this is %v", k)
	}
	vmlinux := kernelBTF(t)
	specs := []MapSpec{
		{Name: "progs", Type: maps.TypeProgArray, KeySize: 4, ValueSize: 4, MaxEntries: 4},
		{Name: "a", Type: maps.TypeArray, KeySize: 4, ValueSize: 64, MaxEntries: 1},
		{Name: "rb", Type: maps.TypeRingBuf, MaxEntries: 4096},
	}
	var models []verifier.MapSpec
	for _, m := range specs {
		models = append(models, verifier.MapSpec{Name: m.Name, Type: m.Type, KeySize: m.KeySize, ValueSize: m.ValueSize, MaxEntries: m.MaxEntries})
	}

	emit := func(insns ...ebpf.Instruction) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) { a.Emit(insns...) }
	}
	// tail jumps to entry 1 with the context in R6.
	tail := []ebpf.Instruction{ebpf.Mov64Reg(cR1, cR6), ebpf.LdMapFD(cR2, 0), ebpf.Mov64Imm(cR3, 1), ebpf.CallImm(ebpf.HelperTailCall)}
	then := func(insns ...ebpf.Instruction) func(a *ebpf.Assembler) {
		return emit(append(append([]ebpf.Instruction(nil), tail...), insns...)...)
	}
	ret := func(v int32) []ebpf.Instruction { return []ebpf.Instruction{ebpf.Mov64Imm(cR0, v), ebpf.Exit()} }
	cases := []struct {
		name string
		body func(a *ebpf.Assembler)
	}{
		{"no tail call", emit(ret(0)...)},
		{"no tail call, sets no result", emit(ebpf.Exit())},
		{"no tail call, returns the context", emit(ebpf.Mov64Reg(cR0, cR6), ebpf.Exit())},
		{"no tail call, returns 1", emit(ret(1)...)},
		{"no tail call, returns 1<<32", emit(ebpf.LdImm64(cR0, 1<<32), ebpf.Exit())},
		{"no tail call, returns a 32-bit -1", emit(ebpf.Mov32Imm(cR0, -1), ebpf.Exit())},
		{"no tail call, returns a number", emit(ebpf.CallImm(ebpf.HelperKtimeGetNS), ebpf.Exit())},
		{"no tail call, returns a number it found to be 0", func(a *ebpf.Assembler) {
			a.Emit(ebpf.CallImm(ebpf.HelperKtimeGetNS))
			a.Jump(ebpf.JeqImm(cR0, 0, 0), "out")
			a.Emit(ebpf.Mov64Imm(cR0, 0))
			a.Label("out")
			a.Emit(ebpf.Exit())
		}},
		{"no tail call, returns a number whose low half it found to be 0", func(a *ebpf.Assembler) {
			a.Emit(ebpf.CallImm(ebpf.HelperKtimeGetNS))
			a.Jump(ebpf.Jeq32Imm(cR0, 0, 0), "out")
			a.Emit(ebpf.Mov64Imm(cR0, 0))
			a.Label("out")
			a.Emit(ebpf.Exit())
		}},
		{"a tail call", then(ret(0)...)},
		{"two tail calls", then(append(append([]ebpf.Instruction(nil), tail...), ret(0)...)...)},
		{"returns 1 after it", then(ret(1)...)},
		{"returns -1 after it", then(ret(-1)...)},
		{"returns R0 after it", then(ebpf.Exit())},
		{"returns the context after it", then(ebpf.Mov64Reg(cR0, cR6), ebpf.Exit())},
		{"reads R1 after it", then(append([]ebpf.Instruction{ebpf.Mov64Reg(cR7, cR1)}, ret(0)...)...)},
		{"reads R3 after it", then(append([]ebpf.Instruction{ebpf.Mov64Reg(cR7, cR3)}, ret(0)...)...)},
		{"loads an argument after it", then(append([]ebpf.Instruction{ebpf.LdxW(cR7, cR6, 0)}, ret(0)...)...)},
		{"keeps the stack over it", func(a *ebpf.Assembler) {
			a.Emit(ebpf.StDW(cR10, -8, 0))
			a.Emit(tail...)
			a.Emit(ebpf.LdxDW(cR0, cR10, -8), ebpf.Exit())
		}},
		{"an index it does not know", func(a *ebpf.Assembler) {
			a.Emit(ebpf.CallImm(ebpf.HelperKtimeGetNS), ebpf.Mov64Reg(cR1, cR6), ebpf.LdMapFD(cR2, 0), ebpf.Mov64Reg(cR3, cR0), ebpf.CallImm(ebpf.HelperTailCall))
			a.Emit(ret(0)...)
		}},
		{"an index past the end", emit(append([]ebpf.Instruction{ebpf.Mov64Reg(cR1, cR6), ebpf.LdMapFD(cR2, 0), ebpf.Mov64Imm(cR3, 9), ebpf.CallImm(ebpf.HelperTailCall)}, ret(0)...)...)},
		{"an index that is a pointer", emit(append([]ebpf.Instruction{ebpf.Mov64Reg(cR1, cR6), ebpf.LdMapFD(cR2, 0), ebpf.Mov64Reg(cR3, cR10), ebpf.CallImm(ebpf.HelperTailCall)}, ret(0)...)...)},
		{"no index", emit(append([]ebpf.Instruction{ebpf.Mov64Reg(cR1, cR6), ebpf.LdMapFD(cR2, 0), ebpf.CallImm(ebpf.HelperTailCall)}, ret(0)...)...)},
		{"zero for the context", emit(append([]ebpf.Instruction{ebpf.Mov64Imm(cR1, 0), ebpf.LdMapFD(cR2, 0), ebpf.Mov64Imm(cR3, 1), ebpf.CallImm(ebpf.HelperTailCall)}, ret(0)...)...)},
		{"the stack for the context", emit(append([]ebpf.Instruction{ebpf.Mov64Reg(cR1, cR10), ebpf.LdMapFD(cR2, 0), ebpf.Mov64Imm(cR3, 1), ebpf.CallImm(ebpf.HelperTailCall)}, ret(0)...)...)},
		{"a context that was moved", emit(append([]ebpf.Instruction{ebpf.Mov64Reg(cR1, cR6), ebpf.Add64Imm(cR1, 8), ebpf.LdMapFD(cR2, 0), ebpf.Mov64Imm(cR3, 1), ebpf.CallImm(ebpf.HelperTailCall)}, ret(0)...)...)},
		{"an array for the program array", emit(append([]ebpf.Instruction{ebpf.Mov64Reg(cR1, cR6), ebpf.LdMapFD(cR2, 1), ebpf.Mov64Imm(cR3, 1), ebpf.CallImm(ebpf.HelperTailCall)}, ret(0)...)...)},
		{"zero for the program array", emit(append([]ebpf.Instruction{ebpf.Mov64Reg(cR1, cR6), ebpf.Mov64Imm(cR2, 0), ebpf.Mov64Imm(cR3, 1), ebpf.CallImm(ebpf.HelperTailCall)}, ret(0)...)...)},
		{"a lookup in the program array", emit(append([]ebpf.Instruction{ebpf.StW(cR10, -4, 0), ebpf.LdMapFD(cR1, 0), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -4), ebpf.CallImm(ebpf.HelperMapLookupElem)}, ret(0)...)...)},
		{"holds a ring buffer reservation", func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdMapFD(cR1, 2), ebpf.Mov64Imm(cR2, 8), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperRingbufReserve))
			a.Jump(ebpf.JeqImm(cR0, 0, 0), "none")
			a.Emit(ebpf.Mov64Reg(cR7, cR0))
			a.Emit(tail...)
			a.Emit(ebpf.Mov64Reg(cR1, cR7), ebpf.Mov64Imm(cR2, 0), ebpf.CallImm(ebpf.HelperRingbufDiscard))
			a.Label("none")
			a.Emit(ret(0)...)
		}},
		{"in a loop", func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(cR7, 0))
			a.Label("next")
			a.Emit(tail...)
			a.Emit(ebpf.Add64Imm(cR7, 1))
			a.Jump(ebpf.JltImm(cR7, 5, 0), "next")
			a.Emit(ret(0)...)
		}},
	}
	for _, h := range []struct {
		name   string
		typ    progs.Type
		attach progs.AttachType
		target string
		flags  uint32
	}{
		{"fentry", progs.TypeTracing, progs.AttachTraceFentry, "bpf_fentry_test1", 0},
		{"fexit", progs.TypeTracing, progs.AttachTraceFexit, "bpf_fentry_test1", 0},
		{"lsm", progs.TypeLSM, progs.AttachLSMMAC, "file_open", 0},
		{"lsm.s", progs.TypeLSM, progs.AttachLSMMAC, "file_open", verifier.FlagSleepable},
		{"lsm void", progs.TypeLSM, progs.AttachLSMMAC, "file_free_security", 0},
		{"sched_cls", progs.TypeSchedCLS, 0, "", 0},
	} {
		var id uint32
		if h.target != "" {
			target := h.target
			if h.typ == progs.TypeLSM {
				target = "bpf_lsm_" + target
			}
			f := vmlinux.Func(target)
			if f == nil {
				t.Logf("no function %s", target)
				continue
			}
			id = f.ID
		}
		for _, c := range cases {
			var a ebpf.Assembler
			a.Emit(ebpf.Mov64Reg(cR6, cR1))
			c.body(&a)
			insns, err := a.Assemble()
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			p, res, err := LoadProgram(ProgramSpec{Type: h.typ, AttachType: uint32(h.attach), License: "GPL", Instructions: insns,
				Maps: specs, AttachBTFID: id, Flags: h.flags}, WithLogLevel(1))
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			accepts, why := p != nil, ""
			if accepts {
				_ = p.Close()
			} else {
				why = res.Errno.Error() + " " + tailLog(res.Log, 2)
			}
			_, err = verifier.Verify(&verifier.Program{Instructions: insns, Type: h.typ, AttachType: h.attach, AttachTo: h.target,
				GPL: true, Flags: h.flags, Maps: models}, verifier.WithKernel(k), verifier.WithKernelBTF(vmlinux))
			verdict := "agreed"
			switch {
			case errors.Is(err, verifier.ErrNotImplemented):
				verdict = "not judged"
			case (err == nil) != accepts:
				verdict = "DISAGREE"
				t.Errorf("%s, %s: the kernel accepts=%v, the verifier says %v; %s", h.name, c.name, accepts, errOrOK(err), why)
			}
			t.Logf("CILH tail %s [%s; %s] accepts=%v, %s: verifier: %v; %s", rel, h.name, c.name, accepts, verdict, errOrOK(err), why)
		}
	}
}

// TestOracleTailCallFunction makes tail calls, and loads from the packet with
// LD_ABS, in functions that return what their BTF says. Either can leave the
// function before it sets a result.
func TestOracleTailCallFunction(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	vmlinux := kernelBTF(t)
	specs := []MapSpec{{Name: "progs", Type: maps.TypeProgArray, KeySize: 4, ValueSize: 4, MaxEntries: 4}}
	models := []verifier.MapSpec{{Name: "progs", Type: maps.TypeProgArray, KeySize: 4, ValueSize: 4, MaxEntries: 4}}

	leaves := []struct {
		name  string
		insns []ebpf.Instruction
	}{
		{"tail call", []ebpf.Instruction{ebpf.Mov64Reg(cR1, cR6), ebpf.LdMapFD(cR2, 0), ebpf.Mov64Imm(cR3, 1), ebpf.CallImm(ebpf.HelperTailCall)}},
		{"LD_ABS", []ebpf.Instruction{ebpf.LdAbsB(0)}},
	}
	type shape struct {
		name string

		// build makes the program from the instructions that may leave the
		// function "sub".
		build func(a *ebpf.Assembler, leave []ebpf.Instruction)
	}
	enter := func(a *ebpf.Assembler, leave []ebpf.Instruction) {
		a.Label("sub")
		a.Emit(ebpf.Mov64Reg(cR6, cR1), ebpf.Mov64Reg(cR7, cR2))
		a.Emit(leave...)
	}
	call := func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(cR1, cR6), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -8))
		a.Call("sub")
	}
	ret := func(a *ebpf.Assembler, v int32) { a.Emit(ebpf.Mov64Imm(cR0, v), ebpf.Exit()) }
	badLoad := []ebpf.Instruction{ebpf.Mov64Imm(cR3, 0), ebpf.LdxDW(cR3, cR3, 0)}
	shapes := []shape{
		{"returns 0", func(a *ebpf.Assembler, leave []ebpf.Instruction) {
			call(a)
			ret(a, 0)
			enter(a, leave)
			ret(a, 0)
		}},
		{"sets no result", func(a *ebpf.Assembler, leave []ebpf.Instruction) {
			call(a)
			ret(a, 0)
			enter(a, leave)
			a.Emit(ebpf.Exit())
		}},
		{"sets no result, which the caller returns", func(a *ebpf.Assembler, leave []ebpf.Instruction) {
			call(a)
			a.Emit(ebpf.Exit())
			enter(a, leave)
			a.Emit(ebpf.Exit())
		}},
		{"returns the context, which the caller reads", func(a *ebpf.Assembler, leave []ebpf.Instruction) {
			call(a)
			a.Emit(ebpf.LdxDW(cR0, cR0, 0))
			ret(a, 0)
			enter(a, leave)
			a.Emit(ebpf.Mov64Reg(cR0, cR6), ebpf.Exit())
		}},
		{"returns the context, which the caller compares", func(a *ebpf.Assembler, leave []ebpf.Instruction) {
			call(a)
			a.Jump(ebpf.JeqImm(cR0, 0, 0), "out")
			a.Label("out")
			ret(a, 0)
			enter(a, leave)
			a.Emit(ebpf.Mov64Reg(cR0, cR6), ebpf.Exit())
		}},
		{"returns 0, which the caller returns", func(a *ebpf.Assembler, leave []ebpf.Instruction) {
			call(a)
			a.Emit(ebpf.Exit())
			enter(a, leave)
			ret(a, 0)
		}},
		{"returns 1, which the caller returns", func(a *ebpf.Assembler, leave []ebpf.Instruction) {
			call(a)
			a.Emit(ebpf.Exit())
			enter(a, leave)
			ret(a, 1)
		}},
		{"returns 0, which decides a bad load", func(a *ebpf.Assembler, leave []ebpf.Instruction) {
			call(a)
			a.Jump(ebpf.JeqImm(cR0, 0, 0), "out")
			a.Emit(badLoad...)
			a.Label("out")
			ret(a, 0)
			enter(a, leave)
			ret(a, 0)
		}},
		{"clears the stack, which decides a bad load", func(a *ebpf.Assembler, leave []ebpf.Instruction) {
			a.Emit(ebpf.StDW(cR10, -8, 1))
			call(a)
			a.Emit(ebpf.LdxDW(cR1, cR10, -8))
			a.Jump(ebpf.JeqImm(cR1, 0, 0), "out")
			a.Emit(badLoad...)
			a.Label("out")
			ret(a, 0)
			enter(a, leave)
			a.Emit(ebpf.StDW(cR7, 0, 0))
			ret(a, 0)
		}},
		{"sets the stack that the caller reads", func(a *ebpf.Assembler, leave []ebpf.Instruction) {
			call(a)
			a.Emit(ebpf.LdxDW(cR1, cR10, -8))
			ret(a, 0)
			enter(a, leave)
			a.Emit(ebpf.StDW(cR7, 0, 0))
			ret(a, 0)
		}},
		{"is never reached", func(a *ebpf.Assembler, leave []ebpf.Instruction) {
			a.Emit(ebpf.Mov64Imm(cR0, 0))
			a.Jump(ebpf.JeqImm(cR0, 0, 0), "out")
			call(a)
			a.Label("out")
			ret(a, 0)
			enter(a, leave)
			ret(a, 0)
		}},
		{"is called by a function", func(a *ebpf.Assembler, leave []ebpf.Instruction) {
			a.Emit(ebpf.Mov64Reg(cR1, cR6))
			a.Call("mid")
			ret(a, 0)
			a.Label("mid")
			a.Emit(ebpf.Mov64Reg(cR6, cR1))
			call(a)
			ret(a, 0)
			enter(a, leave)
			ret(a, 0)
		}},
		{"is only in the main function", func(a *ebpf.Assembler, leave []ebpf.Instruction) {
			call(a)
			a.Emit(leave...)
			ret(a, 0)
			a.Label("sub")
			ret(a, 0)
		}},
	}
	for _, depth := range []int32{208, 224, 232, 240, 248, 256} {
		shapes = append(shapes, shape{fmt.Sprintf("has a caller that uses %d bytes of stack", depth), func(a *ebpf.Assembler, leave []ebpf.Instruction) {
			a.Emit(ebpf.StDW(cR10, int16(-depth), 0)) //nolint:gosec // see the list
			call(a)
			ret(a, 0)
			enter(a, leave)
			ret(a, 0)
		}}, shape{fmt.Sprintf("has two callers that use 128 and %d bytes of stack", depth-128), func(a *ebpf.Assembler, leave []ebpf.Instruction) {
			a.Emit(ebpf.StDW(cR10, -128, 0), ebpf.Mov64Reg(cR1, cR6))
			a.Call("mid")
			ret(a, 0)
			a.Label("mid")
			a.Emit(ebpf.Mov64Reg(cR6, cR1), ebpf.StDW(cR10, int16(128-depth), 0)) //nolint:gosec // see the list
			call(a)
			ret(a, 0)
			enter(a, leave)
			ret(a, 0)
		}})
	}
	// deep calls a function that brings the chain to 600 bytes of stack,
	// which only fits when the functions have private stacks.
	deep := func(first bool) func(a *ebpf.Assembler, leave []ebpf.Instruction) {
		return func(a *ebpf.Assembler, leave []ebpf.Instruction) {
			a.Emit(ebpf.StDW(cR10, -200, 0))
			if first {
				a.Emit(leave...)
			} else {
				call(a)
			}
			a.Call("mid")
			ret(a, 0)
			a.Label("mid")
			a.Emit(ebpf.StDW(cR10, -400, 0))
			ret(a, 0)
			if !first {
				enter(a, leave)
				ret(a, 0)
			}
		}
	}
	shapes = append(shapes, shape{"next to a function that uses 400 bytes of stack", deep(false)},
		shape{"is in the main function, next to one that uses 400 bytes of stack", deep(true)})
	results := []struct {
		name string

		// typ adds the type of the result, nil is for a program without
		// BTF. void is for the main function.
		typ  func(b *btfBlob) uint32
		void bool

		// since is the first tested release that knows the kind of the type.
		since bpf.KernelVersion
	}{
		{name: "no BTF"},
		{name: "int", typ: func(*btfBlob) uint32 { return 1 }},
		{name: "int, main void", typ: func(*btfBlob) uint32 { return 1 }, void: true},
		{name: "void", typ: func(*btfBlob) uint32 { return 0 }},
		{name: "pointer", typ: func(b *btfBlob) uint32 { return b.add("", kernel.BTFPtr, false, 0, 1) }},
		{name: "typedef of int", typ: func(b *btfBlob) uint32 { return b.add("num", kernel.BTFTypedef, false, 0, 1) }},
		{name: "const int", typ: func(b *btfBlob) uint32 { return b.add("", kernel.BTFConst, false, 0, 1) }},
		{name: "char", typ: func(b *btfBlob) uint32 { return b.add("char", kernel.BTFInt, false, 0, 1, 8) }},
		{name: "__int128", typ: func(b *btfBlob) uint32 { return b.add("__int128", kernel.BTFInt, false, 0, 16, 128) }},
		{name: "struct", typ: func(b *btfBlob) uint32 { return b.add("s", kernel.BTFStruct, false, 1, 4, b.name("x"), 1, 0) }},
		{name: "enum64", typ: func(b *btfBlob) uint32 { return b.add("e64", kernel.BTFEnum64, false, 1, 8, b.name("F"), 0, 0) }, since: bpf.KernelVersion{Major: 6, Minor: 1}},
		{name: "float", typ: func(b *btfBlob) uint32 { return b.add("float", kernel.BTFFloat, false, 0, 4) }, since: bpf.KernelVersion{Major: 5, Minor: 15}},
		{name: "u64", typ: func(b *btfBlob) uint32 { return b.add("u64", kernel.BTFInt, false, 0, 8, 64) }},
		{name: "enum", typ: func(b *btfBlob) uint32 { return b.add("e", kernel.BTFEnum, false, 1, 4, b.name("E"), 0) }},
	}
	for _, h := range []struct {
		name   string
		typ    progs.Type
		attach progs.AttachType
		target string
	}{
		{"fentry", progs.TypeTracing, progs.AttachTraceFentry, "bpf_fentry_test1"},
		{"lsm", progs.TypeLSM, progs.AttachLSMMAC, "file_open"},
		{"lsm void", progs.TypeLSM, progs.AttachLSMMAC, "file_free_security"},
		{"sched_cls", progs.TypeSchedCLS, 0, ""},
		{"kprobe", progs.TypeKprobe, 0, ""},
	} {
		var id uint32
		if h.target != "" {
			target := h.target
			if h.typ == progs.TypeLSM {
				target = "bpf_lsm_" + target
			}
			f := vmlinux.Func(target)
			if f == nil {
				t.Logf("no function %s", target)
				continue
			}
			id = f.ID
		}
		for _, leave := range leaves {
			if leave.name == "LD_ABS" && h.typ != progs.TypeSchedCLS {
				continue
			}
			for i, r := range results {
				if !r.since.IsZero() && !k.AtLeast(r.since) {
					continue
				}
				for j, sh := range shapes {
					if i > 2 && j > 0 {
						// The type of the result is judged apart from what the function does.
						break
					}
					name := h.name + "; " + leave.name + "; " + r.name + "; " + sh.name
					var a ebpf.Assembler
					a.Emit(ebpf.Mov64Reg(cR6, cR1))
					sh.build(&a, leave.insns)
					insns, err := a.Assemble()
					if err != nil {
						t.Fatalf("%s: %v", name, err)
					}
					spec := ProgramSpec{Type: h.typ, AttachType: uint32(h.attach), License: "GPL", Instructions: insns, Maps: specs, AttachBTFID: id}
					vp := &verifier.Program{Instructions: insns, Type: h.typ, AttachType: h.attach, AttachTo: h.target, GPL: true, Maps: models}
					if r.typ != nil {
						blob := btfBase()
						res, mainRes := r.typ(blob), uint32(1)
						if r.void {
							mainRes = 0
						}
						mainProto := blob.add("", kernel.BTFFuncProto, false, 0, mainRes)
						intProto := blob.add("", kernel.BTFFuncProto, false, 0, 1)
						proto := blob.add("", kernel.BTFFuncProto, false, 0, res)
						mainID := blob.add("main", kernel.BTFFunc, false, btf.LinkageStatic, mainProto)
						midID := blob.add("mid", kernel.BTFFunc, false, btf.LinkageStatic, intProto)
						subID := blob.add("sub", kernel.BTFFunc, false, btf.LinkageStatic, proto)
						starts := functionStarts(insns)
						for i, start := range starts {
							fn := midID
							switch i {
							case 0:
								fn = mainID
							case len(starts) - 1:
								fn = subID
							}
							spec.FuncInfo = append(spec.FuncInfo, FuncInfo{InsnOff: start, TypeID: fn})
							vp.FuncInfo = append(vp.FuncInfo, btf.FuncInfo{InsnOff: start, TypeID: fn})
						}
						spec.BTF = blob.bytes()
						if vp.BTF, err = btf.Parse(blob.bytes()); err != nil {
							t.Fatalf("%s: %v", name, err)
						}
					}
					p, res, err := LoadProgram(spec, WithLogLevel(1))
					if err != nil {
						t.Fatalf("%s: %v", name, err)
					}
					if spec.BTF != nil && res.BTF != BTFUsed {
						t.Errorf("%s: BTF %s: %v %s", name, res.BTF, res.BTFErrno, tailLog(res.BTFLog, 2))
					}
					accepts, why := p != nil, ""
					if accepts {
						_ = p.Close()
					} else {
						why = res.Errno.Error() + " " + tailLog(res.Log, 2)
					}
					_, err = verifier.Verify(vp, verifier.WithKernel(k), verifier.WithKernelBTF(vmlinux))
					verdict := "agreed"
					switch {
					case errors.Is(err, verifier.ErrNotImplemented):
						verdict = "not judged"
					case accepts && err != nil && leave.name == "LD_ABS" && k.AtLeast(bpf.KernelVersion{Major: 6, Minor: 19}) && !k.AtLeast(bpf.KernelVersion{Major: 7}):
						// Linux 6.19 does not follow the load that fails.
						verdict = "stricter"
					case (err == nil) != accepts:
						verdict = "DISAGREE"
						t.Errorf("%s: the kernel accepts=%v, the verifier says %v; %s", name, accepts, errOrOK(err), why)
					}
					t.Logf("CILH tailfn %s [%s] accepts=%v, %s: verifier: %v; %s", rel, name, accepts, verdict, errOrOK(err), why)
				}
			}
		}
	}
}

// functionStarts returns the slots at which the functions of a program start.
func functionStarts(insns []ebpf.Instruction) []uint32 {
	starts := []uint32{0}
	slot := 0
	for _, in := range insns {
		if in.Op == ebpf.OpCall && in.Src == ebpf.CallPseudo || in.Op == ebpf.OpLdImm64 && in.Src == ebpf.PseudoFunc {
			starts = append(starts, uint32(slot+1+int(in.Imm))) //nolint:gosec // a handful of instructions
		}
		slot++
		if in.Op == ebpf.OpLdImm64 {
			slot++
		}
	}
	slices.Sort(starts)
	return slices.Compact(starts)
}
