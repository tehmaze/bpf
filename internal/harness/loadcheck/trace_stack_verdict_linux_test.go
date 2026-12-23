//go:build linux

package loadcheck

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
	"github.com/tehmaze/bpf/kernel"
)

// TestOracleTraceHelpers calls bpf_get_stackid, bpf_get_stack,
// bpf_perf_event_output and bpf_loop from the programs that a trampoline
// runs, and from a kprobe to compare with.
func TestOracleTraceHelpers(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	if !k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 10}) {
		t.Skipf("needs Linux 5.10, this is %v", k)
	}
	vmlinux := kernelBTF(t)
	specs := []MapSpec{
		{Name: "stacks", Type: maps.TypeStackTrace, KeySize: 4, ValueSize: 64, MaxEntries: 4},
		{Name: "a", Type: maps.TypeArray, KeySize: 4, ValueSize: 64, MaxEntries: 1},
		{Name: "events", Type: maps.TypePerfEventArray, KeySize: 4, ValueSize: 4, MaxEntries: 4},
		{Name: "rb", Type: maps.TypeRingBuf, MaxEntries: 4096},
		{Name: "ro", Type: maps.TypeArray, KeySize: 4, ValueSize: 64, MaxEntries: 1, Flags: maps.FlagRdonlyProg},
	}
	var models []verifier.MapSpec
	for _, m := range specs {
		models = append(models, verifier.MapSpec{Name: m.Name, Type: m.Type, KeySize: m.KeySize, ValueSize: m.ValueSize, MaxEntries: m.MaxEntries, Flags: m.Flags})
	}
	const stacks, array, events, ring, readOnly = 0, 1, 2, 3, 4
	fFlags := structMember(t, vmlinux, "file", "f_flags")

	type list = []ebpf.Instruction
	emit := func(parts ...list) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			for _, p := range parts {
				a.Emit(p...)
			}
		}
	}
	ret0 := list{ebpf.Mov64Imm(cR0, 0), ebpf.Exit()}
	ctxArg := list{ebpf.Mov64Reg(cR1, cR6)}
	stackID := func(ctx list, m int32) list {
		return append(append(list(nil), ctx...), ebpf.LdMapFD(cR2, m), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperGetStackID))
	}
	fp := func(reg ebpf.Register, off int32) list {
		return list{ebpf.Mov64Reg(reg, cR10), ebpf.Add64Imm(reg, off)}
	}
	fill := func(n int) list {
		var out list
		for i := range n / 8 {
			out = append(out, ebpf.StDW(cR10, int16(-8*(i+1)), 0)) //nolint:gosec // at most 64 slots
		}
		return out
	}
	mapValue := func(reg ebpf.Register, m, off int32) list {
		return list{ebpf.LdMapValue(reg, m, uint32(off))} //nolint:gosec // an offset into the value
	}
	// getStack fills what buf puts in R2, size sets R3.
	getStack := func(buf, size list) list {
		out := append(append(append(list(nil), size...), buf...), ctxArg...)
		return append(out, ebpf.Mov64Imm(cR4, 0), ebpf.CallImm(ebpf.HelperGetStack))
	}
	imm := func(reg ebpf.Register, v int32) list { return list{ebpf.Mov64Imm(reg, v)} }
	random := func(and int32) list {
		return list{ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.And64Imm(cR0, and), ebpf.Mov64Reg(cR3, cR0)}
	}
	file := list{ebpf.LdxDW(cR2, cR6, 0)}
	output := func(m int32, data, size list) list {
		out := append(append(append(list(nil), size...), data...), ctxArg...)
		return append(out, ebpf.LdMapFD(cR2, m), ebpf.LdImm64(cR3, 0xffffffff), ebpf.CallImm(ebpf.HelperPerfEventOutput))
	}
	// index adds R0 to a pointer into the 64 bytes of the array after check.
	index := func(size int32, check func(a *ebpf.Assembler)) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			a.Emit(getStack(mapValue(cR2, array, 0), imm(cR3, size))...)
			check(a)
			a.Emit(mapValue(cR1, array, 0)...)
			a.Emit(ebpf.Add64Reg(cR1, cR0), ebpf.LdxB(cR0, cR1, 0))
			a.Label("out")
			a.Emit(ret0...)
		}
	}
	// loop runs body n times. arg sets R3, the argument of the callback.
	loop := func(n int32, setup, arg list, body func(a *ebpf.Assembler)) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			a.Emit(setup...)
			a.Emit(ebpf.Mov64Imm(cR1, n))
			a.LdFunc(cR2, "body")
			a.Emit(arg...)
			a.Emit(ebpf.Mov64Imm(cR4, 0), ebpf.CallImm(ebpf.HelperLoop))
			a.Emit(ret0...)
			a.Label("body")
			body(a)
		}
	}
	keepCtx := list{ebpf.StxDW(cR10, cR6, -8)}
	theCtx := list{ebpf.LdxDW(cR6, cR2, 0)}

	cases := []struct {
		name string
		body func(a *ebpf.Assembler)

		// since is the first release with what the case uses.
		since bpf.KernelVersion

		// funcs is what the func_info says of the functions.
		funcs funcRecords
	}{
		{name: "stackid", body: emit(stackID(ctxArg, stacks), ret0)},
		{name: "stackid, returned", body: emit(stackID(ctxArg, stacks), list{ebpf.Exit()})},
		{name: "stackid, 0 for the context", body: emit(stackID(imm(cR1, 0), stacks), ret0)},
		{name: "stackid, the stack for the context", body: emit(stackID(list{ebpf.Mov64Reg(cR1, cR10)}, stacks), ret0)},
		{name: "stackid, a moved context", body: emit(stackID(append(append(list(nil), ctxArg...), ebpf.Add64Imm(cR1, 8)), stacks), ret0)},
		{name: "stackid, an array", body: emit(stackID(ctxArg, array), ret0)},
		{name: "stackid, 0 for the map", body: emit(ctxArg, imm(cR2, 0), imm(cR3, 0), list{ebpf.CallImm(ebpf.HelperGetStackID)}, ret0)},
		{name: "stackid, no flags", body: emit(ctxArg, list{ebpf.LdMapFD(cR2, stacks), ebpf.CallImm(ebpf.HelperGetStackID)}, ret0)},
		{name: "stackid, a pointer for the flags", body: emit(ctxArg, list{ebpf.LdMapFD(cR2, stacks), ebpf.Mov64Reg(cR3, cR10), ebpf.CallImm(ebpf.HelperGetStackID)}, ret0)},
		{name: "stackid, an argument for the context", body: emit(list{ebpf.LdxDW(cR1, cR6, 0), ebpf.LdMapFD(cR2, stacks), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperGetStackID)}, ret0)},
		{name: "stackid, result as an offset", body: emit(stackID(ctxArg, stacks), mapValue(cR1, array, 0), list{ebpf.Add64Reg(cR1, cR0), ebpf.LdxB(cR0, cR1, 0)}, ret0)},
		{name: "stackid, reads R3 after it", body: emit(stackID(ctxArg, stacks), list{ebpf.Mov64Reg(cR7, cR3)}, ret0)},
		{name: "a lookup in the stack map", body: emit(list{ebpf.StW(cR10, -4, 0), ebpf.LdMapFD(cR1, stacks)}, fp(cR2, -4), list{ebpf.CallImm(ebpf.HelperMapLookupElem)}, ret0)},

		{name: "stack, into the stack", body: emit(fill(64), getStack(fp(cR2, -64), imm(cR3, 64)), ret0)},
		{name: "stack, into unset stack", body: emit(getStack(fp(cR2, -64), imm(cR3, 64)), ret0)},
		{name: "stack, into unset stack, then read", body: emit(getStack(fp(cR2, -64), imm(cR3, 64)), list{ebpf.LdxDW(cR0, cR10, -64)}, ret0)},
		{name: "stack, past the stack", body: emit(fill(64), getStack(fp(cR2, -64), imm(cR3, 72)), ret0)},
		{name: "stack, over a spilled pointer", body: emit(keepCtx, getStack(fp(cR2, -8), imm(cR3, 8)), list{ebpf.LdxDW(cR1, cR10, -8), ebpf.LdxDW(cR0, cR1, 0)}, ret0)},
		{name: "stack, into a map value", body: emit(getStack(mapValue(cR2, array, 0), imm(cR3, 64)), ret0)},
		{name: "stack, past a map value", body: emit(getStack(mapValue(cR2, array, 8), imm(cR3, 64)), ret0)},
		{name: "stack, into a read-only map", body: emit(getStack(mapValue(cR2, readOnly, 0), imm(cR3, 64)), ret0)},
		{name: "stack, size 0", body: emit(getStack(mapValue(cR2, array, 0), imm(cR3, 0)), ret0)},
		{name: "stack, size 0 into 0", body: emit(getStack(imm(cR2, 0), imm(cR3, 0)), ret0)},
		{name: "stack, 8 bytes into 0", body: emit(getStack(imm(cR2, 0), imm(cR3, 8)), ret0)},
		{name: "stack, a negative size", body: emit(getStack(mapValue(cR2, array, 0), imm(cR3, -8)), ret0)},
		{name: "stack, an unknown size to 63", body: emit(getStack(mapValue(cR2, array, 0), random(63)), ret0)},
		{name: "stack, an unknown size to 127", body: emit(getStack(mapValue(cR2, array, 0), random(127)), ret0)},
		{name: "stack, a pointer for the size", body: emit(getStack(mapValue(cR2, array, 0), list{ebpf.Mov64Reg(cR3, cR10)}), ret0)},
		{name: "stack, into an argument", body: emit(getStack(file, imm(cR3, 8)), ret0)},
		{name: "stack, into the context", body: emit(getStack(list{ebpf.Mov64Reg(cR2, cR6)}, imm(cR3, 8)), ret0)},
		{name: "stack, 0 for the context", body: emit(mapValue(cR2, array, 0), imm(cR1, 0), imm(cR3, 8), imm(cR4, 0), list{ebpf.CallImm(ebpf.HelperGetStack)}, ret0)},
		{name: "stack, no flags", body: emit(mapValue(cR2, array, 0), ctxArg, imm(cR3, 8), list{ebpf.CallImm(ebpf.HelperGetStack)}, ret0)},
		{name: "stack, into the ring buffer", body: func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdMapFD(cR1, ring), ebpf.Mov64Imm(cR2, 64), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperRingbufReserve))
			a.Jump(ebpf.JeqImm(cR0, 0, 0), "out")
			a.Emit(ebpf.Mov64Reg(cR7, cR0))
			a.Emit(getStack(list{ebpf.Mov64Reg(cR2, cR7)}, imm(cR3, 64))...)
			a.Emit(ebpf.Mov64Reg(cR1, cR7), ebpf.Mov64Imm(cR2, 0), ebpf.CallImm(ebpf.HelperRingbufSubmit))
			a.Label("out")
			a.Emit(ret0...)
		}},
		{name: "stack, result as an offset", body: index(63, func(*ebpf.Assembler) {})},
		{name: "stack, result as an offset where it is not negative", body: index(63, func(a *ebpf.Assembler) { a.Jump(ebpf.JsltImm(cR0, 0, 0), "out") })},
		{name: "stack, result as an offset where its low half is not negative", body: index(63, func(a *ebpf.Assembler) { a.Jump(ebpf.Jslt32Imm(cR0, 0, 0), "out") })},
		{name: "stack, low half of the result as an offset where it is not negative", body: index(63, func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov32Reg(cR0, cR0))
			a.Jump(ebpf.Jslt32Imm(cR0, 0, 0), "out")
		})},
		{name: "stack, result below -4095 decides a bad load", body: emit(getStack(mapValue(cR2, array, 0), imm(cR3, 64)),
			list{ebpf.JsgeImm(cR0, -4095, 2), ebpf.Mov64Imm(cR1, 0), ebpf.LdxDW(cR0, cR1, 0)}, ret0)},
		{name: "stack, result of -4095 decides a bad load", body: emit(getStack(mapValue(cR2, array, 0), imm(cR3, 64)),
			list{ebpf.JsgtImm(cR0, -4095, 2), ebpf.Mov64Imm(cR1, 0), ebpf.LdxDW(cR0, cR1, 0)}, ret0)},
		{name: "stack, low half of the result below -4095 decides a bad load", body: emit(getStack(mapValue(cR2, array, 0), imm(cR3, 64)),
			list{ebpf.Jsge32Imm(cR0, -4095, 2), ebpf.Mov64Imm(cR1, 0), ebpf.LdxDW(cR0, cR1, 0)}, ret0)},
		{name: "string, result below -4095 decides a bad load", body: emit(mapValue(cR1, array, 0), imm(cR2, 64), imm(cR3, 0), list{ebpf.CallImm(ebpf.HelperProbeReadKernelStr)},
			list{ebpf.JsgeImm(cR0, -4095, 2), ebpf.Mov64Imm(cR1, 0), ebpf.LdxDW(cR0, cR1, 0)}, ret0)},
		{name: "stack, result up to 64 as an offset", body: index(64, func(a *ebpf.Assembler) { a.Jump(ebpf.JsltImm(cR0, 0, 0), "out") })},

		{name: "output, stack", body: emit(fill(16), output(events, fp(cR4, -16), imm(cR5, 16)), ret0)},
		{name: "output, unset stack", body: emit(output(events, fp(cR4, -16), imm(cR5, 16)), ret0)},
		{name: "output, map value", body: emit(output(events, mapValue(cR4, array, 0), imm(cR5, 64)), ret0)},
		{name: "output, past a map value", body: emit(output(events, mapValue(cR4, array, 0), imm(cR5, 65)), ret0)},
		{name: "output, read-only map value", body: emit(output(events, mapValue(cR4, readOnly, 0), imm(cR5, 64)), ret0)},
		{name: "output, size 0", body: emit(output(events, mapValue(cR4, array, 0), imm(cR5, 0)), ret0)},
		{name: "output, size 0 of 0", body: emit(output(events, imm(cR4, 0), imm(cR5, 0)), ret0)},
		{name: "output, an argument", body: emit(output(events, list{ebpf.LdxDW(cR4, cR6, 0)}, imm(cR5, 8)), ret0)},
		{name: "output, the context", body: emit(output(events, list{ebpf.Mov64Reg(cR4, cR6)}, imm(cR5, 8)), ret0)},
		{name: "output, a stack map", body: emit(output(stacks, mapValue(cR4, array, 0), imm(cR5, 8)), ret0)},
		{name: "output, an array", body: emit(output(array, mapValue(cR4, array, 0), imm(cR5, 8)), ret0)},
		{name: "output, result returned", body: emit(output(events, mapValue(cR4, array, 0), imm(cR5, 8)), list{ebpf.Exit()})},

		{name: "loop, does nothing", since: since61, body: loop(4, nil, imm(cR3, 0), emit(ret0))},
		{name: "loop, no func_info", since: since61, funcs: noRecords, body: loop(4, nil, imm(cR3, 0), emit(ret0))},
		{name: "loop, a global function", since: since61, funcs: globalFuncs, body: loop(4, nil, imm(cR3, 0), emit(ret0))},
		{name: "loop, a void function", since: since61, funcs: voidFuncs, body: loop(4, nil, imm(cR3, 0), emit(ret0))},
		{name: "loop, no func_info, runs 0 times", since: since61, funcs: noRecords, body: loop(0, nil, imm(cR3, 0), emit(ret0))},
		{name: "a function address, no func_info", since: since515, funcs: noRecords, body: func(a *ebpf.Assembler) {
			a.LdFunc(cR2, "body")
			a.Emit(ret0...)
			a.Label("body")
			a.Emit(ret0...)
		}},
		{name: "a function address, no func_info, never reached", since: since515, funcs: noRecords, body: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(cR0, 0))
			a.Jump(ebpf.JeqImm(cR0, 0, 0), "out")
			a.LdFunc(cR2, "body")
			a.Label("out")
			a.Emit(ret0...)
			a.Label("body")
			a.Emit(ret0...)
		}},
		{name: "loop, returns 1", since: since61, body: loop(4, nil, imm(cR3, 0), emit(imm(cR0, 1), list{ebpf.Exit()}))},
		{name: "loop, returns 2", since: since61, body: loop(4, nil, imm(cR3, 0), emit(imm(cR0, 2), list{ebpf.Exit()}))},
		{name: "loop, returns -1", since: since61, body: loop(4, nil, imm(cR3, 0), emit(imm(cR0, -1), list{ebpf.Exit()}))},
		{name: "loop, sets no result", since: since61, body: loop(4, nil, imm(cR3, 0), emit(list{ebpf.Exit()}))},
		{name: "loop, returns its argument", since: since61, body: loop(4, nil, fp(cR3, -8), emit(list{ebpf.Mov64Reg(cR0, cR2), ebpf.Exit()}))},
		{name: "loop, the context for its argument", since: since61, body: loop(4, nil, list{ebpf.Mov64Reg(cR3, cR6)}, emit(ret0))},
		{name: "loop, a map value for its argument", since: since61, body: loop(4, nil, mapValue(cR3, array, 0), emit(ret0))},
		{name: "loop, 1 for its argument", since: since61, body: loop(4, nil, imm(cR3, 1), emit(ret0))},
		{name: "loop, an argument for its argument", since: since61, body: loop(4, nil, list{ebpf.LdxDW(cR3, cR6, 0)}, emit(ret0))},
		{name: "loop, reads R6 of the caller", since: since61, body: loop(4, nil, imm(cR3, 0), emit(list{ebpf.LdxDW(cR0, cR6, 0)}, ret0))},
		{name: "loop, reads the context", since: since61, body: loop(4, keepCtx, fp(cR3, -8), emit(theCtx, list{ebpf.LdxDW(cR1, cR6, 0)}, ret0))},
		{name: "loop, reads past the context", since: since61, body: loop(4, keepCtx, fp(cR3, -8), emit(theCtx, list{ebpf.LdxDW(cR1, cR6, 160)}, ret0))},
		{name: "loop, reads through an argument", since: since61, body: loop(4, keepCtx, fp(cR3, -8), emit(theCtx, list{ebpf.LdxDW(cR1, cR6, 0), ebpf.LdxW(cR1, cR1, fFlags)}, ret0))},
		{name: "loop, reads through an argument that the caller loaded", since: since61, body: loop(4, list{ebpf.LdxDW(cR1, cR6, 0), ebpf.StxDW(cR10, cR1, -8)}, fp(cR3, -8), emit(theCtx, list{ebpf.LdxW(cR1, cR6, fFlags)}, ret0))},
		{name: "loop, writes through an argument", since: since61, body: loop(4, keepCtx, fp(cR3, -8), emit(theCtx, list{ebpf.LdxDW(cR1, cR6, 0), ebpf.StW(cR1, fFlags, 0)}, ret0))},
		{name: "loop, takes the stack", since: since61, body: loop(4, keepCtx, fp(cR3, -8), emit(theCtx, stackID(ctxArg, stacks), getStack(mapValue(cR2, array, 0), imm(cR3, 64)), ret0))},
		{name: "loop, sends an event", since: since61, body: loop(4, keepCtx, fp(cR3, -8), emit(theCtx, output(events, mapValue(cR4, array, 0), imm(cR5, 64)), ret0))},
		{name: "loop, keeps an argument for the next round", since: since61, body: loop(4, append(append(list(nil), keepCtx...), ebpf.StDW(cR10, -16, 0)), fp(cR3, -16), func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdxDW(cR6, cR2, 8), ebpf.LdxDW(cR1, cR2, 0))
			a.Jump(ebpf.JeqImm(cR1, 0, 0), "first")
			a.Emit(ebpf.LdxW(cR1, cR1, fFlags))
			a.Label("first")
			a.Emit(ebpf.LdxDW(cR1, cR6, 0), ebpf.StxDW(cR2, cR1, 0))
			a.Emit(ret0...)
		})},
		{name: "loop, index as an offset", since: since61, body: loop(4, nil, imm(cR3, 0), emit(mapValue(cR3, array, 0), list{ebpf.Add64Reg(cR3, cR1), ebpf.LdxB(cR0, cR3, 0)}, ret0))},
		{name: "loop, index below 64 as an offset", since: since61, body: loop(4, nil, imm(cR3, 0), func(a *ebpf.Assembler) {
			a.Jump(ebpf.JgtImm(cR1, 63, 0), "large")
			a.Emit(mapValue(cR3, array, 0)...)
			a.Emit(ebpf.Add64Reg(cR3, cR1), ebpf.LdxB(cR0, cR3, 0))
			a.Label("large")
			a.Emit(ret0...)
		})},
		{name: "loop, runs in a loop", since: since61, body: loop(4, keepCtx, fp(cR3, -8), func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(cR1, 2))
			a.LdFunc(cR2, "inner")
			a.Emit(ebpf.Mov64Imm(cR3, 0), ebpf.Mov64Imm(cR4, 0), ebpf.CallImm(ebpf.HelperLoop))
			a.Emit(ret0...)
			a.Label("inner")
			a.Emit(ret0...)
		})},
		{name: "loop, flags that are not set", since: since61, body: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(cR1, 4))
			a.LdFunc(cR2, "body")
			a.Emit(ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperLoop))
			a.Emit(ret0...)
			a.Label("body")
			a.Emit(ret0...)
		}},
		{name: "loop, result returned", since: since61, body: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(cR1, 4))
			a.LdFunc(cR2, "body")
			a.Emit(ebpf.Mov64Imm(cR3, 0), ebpf.Mov64Imm(cR4, 0), ebpf.CallImm(ebpf.HelperLoop), ebpf.Exit())
			a.Label("body")
			a.Emit(ret0...)
		}},
	}
	for _, h := range []struct {
		name   string
		typ    progs.Type
		attach progs.AttachType
		target string
		flags  uint32
	}{
		{"fentry", progs.TypeTracing, progs.AttachTraceFentry, "security_file_open", 0},
		{"fexit", progs.TypeTracing, progs.AttachTraceFexit, "security_file_open", 0},
		{"lsm", progs.TypeLSM, progs.AttachLSMMAC, "file_open", 0},
		{"lsm void", progs.TypeLSM, progs.AttachLSMMAC, "file_free_security", 0},
		{"lsm.s", progs.TypeLSM, progs.AttachLSMMAC, "file_open", verifier.FlagSleepable},
		{"kprobe", progs.TypeKprobe, 0, "", 0},
		{"tracepoint", progs.TypeTracepoint, 0, "", 0},
		{"raw_tp", progs.TypeRawTracepoint, 0, "", 0},
		{"perf_event", progs.TypePerfEvent, 0, "", 0},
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
			if !c.since.IsZero() && !k.AtLeast(c.since) {
				continue
			}
			var a ebpf.Assembler
			a.Emit(ebpf.Mov64Reg(cR6, cR1))
			c.body(&a)
			insns, err := a.Assemble()
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			spec := ProgramSpec{Type: h.typ, AttachType: uint32(h.attach), License: "GPL", Instructions: insns,
				Maps: specs, AttachBTFID: id, Flags: h.flags}
			vp := &verifier.Program{Instructions: insns, Type: h.typ, AttachType: h.attach, AttachTo: h.target,
				GPL: true, Flags: h.flags, Maps: models}
			c.funcs.describe(t, &spec, vp)
			p, res, err := LoadProgram(spec, WithLogLevel(1))
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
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
			case accepts && err != nil && (c.name == "stack, into a read-only map" && !k.AtLeast(bpf.KernelVersion{Major: 6, Minor: 6}) ||
				c.name == "output, an argument" && h.typ == progs.TypeLSM):
				// Kernels up to 6.1 let bpf_get_stack write to a read-only
				// map, and some take a kernel object as event data in LSM
				// programs. The verifier refuses both.
				verdict = "stricter"
			case accepts && err != nil && c.name == "stack, result as an offset where its low half is not negative":
				// The kernels from 6.12 use the signed low half to bound a
				// value that fits in it.
				verdict = "stricter"
			case (err == nil) != accepts:
				verdict = "DISAGREE"
				t.Errorf("%s, %s: the kernel accepts=%v, the verifier says %v; %s", h.name, c.name, accepts, errOrOK(err), why)
			}
			t.Logf("CILH trace %s [%s; %s] accepts=%v, %s: verifier: %v; %s", rel, h.name, c.name, accepts, verdict, errOrOK(err), why)
		}
	}
}

// funcRecords is what the func_info of a program with several functions says.
// The zero value describes every function as a static one that returns int.
type funcRecords int

const (
	// noRecords leaves out the BTF.
	noRecords funcRecords = iota + 1

	// globalFuncs and voidFuncs describe the functions after the first.
	globalFuncs
	voidFuncs
)

// describe adds BTF and func_info for the functions of a program to spec and
// to vp. A program of one function needs none.
func (r funcRecords) describe(t *testing.T, spec *ProgramSpec, vp *verifier.Program) {
	t.Helper()
	starts := functionStarts(spec.Instructions)
	if r == noRecords || len(starts) == 1 {
		return
	}
	linkage, result := uint32(btf.LinkageStatic), uint32(1)
	switch r {
	case globalFuncs:
		linkage = btf.LinkageGlobal
	case voidFuncs:
		result = 0
	}
	blob := btfBase()
	mainID := blob.add("main", kernel.BTFFunc, false, btf.LinkageStatic, blob.add("", kernel.BTFFuncProto, false, 0, 1))
	fnID := blob.add("fn", kernel.BTFFunc, false, linkage, blob.add("", kernel.BTFFuncProto, false, 0, result))
	for i, start := range starts {
		id := fnID
		if i == 0 {
			id = mainID
		}
		spec.FuncInfo = append(spec.FuncInfo, FuncInfo{InsnOff: start, TypeID: id})
		vp.FuncInfo = append(vp.FuncInfo, btf.FuncInfo{InsnOff: start, TypeID: id})
	}
	spec.BTF = blob.bytes()
	var err error
	if vp.BTF, err = btf.Parse(spec.BTF); err != nil {
		t.Fatal(err)
	}
}

// since515 is the first tested release that takes the address of a function.
var since515 = bpf.KernelVersion{Major: 5, Minor: 15}

// since61 is the first tested release with bpf_loop.
var since61 = bpf.KernelVersion{Major: 6, Minor: 1}

// structMember returns the offset of a member of a struct, or of one of its
// unnamed members.
func structMember(t *testing.T, spec *btf.Spec, name, member string) int16 {
	t.Helper()
	var find func(typ *btf.Type, base uint32) (uint32, bool)
	find = func(typ *btf.Type, base uint32) (uint32, bool) {
		for _, m := range typ.Members {
			if m.Name == member {
				return base + m.Offset/8, true
			}
			if m.Name != "" {
				continue
			}
			if in := spec.Strip(m.Type); in != nil {
				if off, ok := find(in, base+m.Offset/8); ok {
					return off, true
				}
			}
		}
		return 0, false
	}
	for _, typ := range spec.TypesByName(name, btf.KindStruct) {
		if off, ok := find(typ, 0); ok {
			return int16(off) //nolint:gosec // a small struct
		}
	}
	t.Fatalf("no member %s in struct %s", member, name)
	return 0
}
