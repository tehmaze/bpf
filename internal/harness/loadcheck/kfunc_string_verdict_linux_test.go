//go:build linux

package loadcheck

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
)

// TestOracleStringKfuncs calls bpf_strnstr, bpf_strncasestr and the number
// iterator from several program types, behind a test of the address of the
// function and without one, and uses that address in other ways. A function
// that the running kernel lacks has the address 0, and a call of it is one of
// an unknown helper, as libbpf makes them.
func TestOracleStringKfuncs(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	if !k.AtLeast(since61) {
		t.Skipf("needs Linux 6.1, this is %v", k)
	}
	vmlinux := kernelBTF(t)
	specs := []MapSpec{{Name: "a", Type: maps.TypeArray, KeySize: 4, ValueSize: 64, MaxEntries: 1}}
	models := []verifier.MapSpec{{Name: "a", Type: maps.TypeArray, KeySize: 4, ValueSize: 64, MaxEntries: 1}}

	names := []string{"bpf_strnstr", "bpf_strncasestr", "bpf_iter_num_new", "bpf_iter_num_next", "bpf_iter_num_destroy", "vfs_read"}
	var externs []ebpf.Extern
	for _, n := range names {
		externs = append(externs, ebpf.Extern{Name: n, Kind: ebpf.ExternKfunc, Weak: true}, ebpf.Extern{Name: n, Kind: ebpf.ExternKsym, Weak: true})
	}
	const strnstr, strncasestr, iterNew, iterNext, iterDestroy, plain = 0, 2, 4, 6, 8, 10

	type list = []ebpf.Instruction
	call := func(fn int32) ebpf.Instruction {
		return ebpf.Instruction{Op: ebpf.OpCall, Src: ebpf.CallKfunc, Imm: fn}
	}
	addr := func(reg ebpf.Register, fn int32) ebpf.Instruction {
		return ebpf.Instruction{Op: ebpf.OpLdImm64, Dst: reg, Src: ebpf.PseudoBTFID, Imm: fn + 1}
	}
	cat := func(parts ...list) list {
		var out list
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	emit := func(parts ...list) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) { a.Emit(cat(parts...)...) }
	}
	ret0 := list{ebpf.Mov64Imm(cR0, 0), ebpf.Exit()}
	value := func(reg ebpf.Register) list { return list{ebpf.LdMapValue(reg, 0, 0)} }
	args := cat(value(cR1), value(cR2), list{ebpf.Mov64Imm(cR3, 64)})
	// guard runs body when the address of fn is not 0, and returns 0.
	guard := func(fn int32, body func(a *ebpf.Assembler)) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			a.Emit(addr(cR8, fn))
			a.Jump(ebpf.JeqImm(cR8, 0, 0), "out")
			body(a)
			a.Label("out")
			a.Emit(ret0...)
		}
	}
	search := func(s1, s2, n list) func(a *ebpf.Assembler) {
		return guard(strncasestr, emit(s1, s2, n, list{call(strncasestr)}))
	}
	n64 := list{ebpf.Mov64Imm(cR3, 64)}
	iter := func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -8), ebpf.Mov64Imm(cR2, 0), ebpf.Mov64Imm(cR3, 4), call(iterNew))
		a.Label("next")
		a.Emit(ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -8), call(iterNext))
		a.Jump(ebpf.JneImm(cR0, 0, 0), "next")
		a.Emit(ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -8), call(iterDestroy))
	}
	bad := list{ebpf.Mov64Imm(cR1, 0), ebpf.LdxDW(cR0, cR1, 0)}

	cases := []struct {
		name string
		body func(a *ebpf.Assembler)
	}{
		{"bpf_strnstr", guard(strnstr, emit(args, list{call(strnstr)}))},
		{"bpf_strncasestr", guard(strncasestr, emit(args, list{call(strncasestr)}))},
		{"bpf_strnstr, not tested", emit(args, list{call(strnstr)}, ret0)},
		{"bpf_strncasestr, not tested", emit(args, list{call(strncasestr)}, ret0)},
		{"tests the other function", func(a *ebpf.Assembler) {
			a.Emit(addr(cR8, strncasestr))
			a.Jump(ebpf.JeqImm(cR8, 0, 0), "out")
			a.Emit(cat(args, list{call(strnstr)})...)
			a.Label("out")
			a.Emit(ret0...)
		}},
		{"the call where the address is 0", func(a *ebpf.Assembler) {
			a.Emit(addr(cR8, strncasestr))
			a.Jump(ebpf.JneImm(cR8, 0, 0), "out")
			a.Emit(cat(args, list{call(strncasestr)})...)
			a.Label("out")
			a.Emit(ret0...)
		}},

		{"0 for the first string", search(list{ebpf.Mov64Imm(cR1, 0)}, value(cR2), n64)},
		{"the context for the first string", search(list{ebpf.Mov64Reg(cR1, cR6)}, value(cR2), n64)},
		{"an argument for the first string", search(list{ebpf.LdxDW(cR1, cR6, 0)}, value(cR2), n64)},
		{"unset stack for the first string", search(list{ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -8)}, value(cR2), n64)},
		{"a map for the second string", search(value(cR1), list{ebpf.LdMapFD(cR2, 0)}, n64)},
		{"past a map value for the second string", search(value(cR1), list{ebpf.LdMapValue(cR2, 0, 60)}, n64)},
		{"the address of the function for the second string", search(value(cR1), list{ebpf.Mov64Reg(cR2, cR8)}, n64)},
		{"an unknown length", search(list{ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.Mov64Reg(cR3, cR0)}, cat(value(cR1), value(cR2)), nil)},
		{"a negative length", search(value(cR1), value(cR2), list{ebpf.Mov64Imm(cR3, -1)})},
		{"a pointer for the length", search(value(cR1), value(cR2), list{ebpf.Mov64Reg(cR3, cR10)})},
		{"no length", search(value(cR1), value(cR2), nil)},

		{"result as an offset", guard(strncasestr, emit(args, list{call(strncasestr)}, value(cR1), list{ebpf.Add64Reg(cR1, cR0), ebpf.LdxB(cR0, cR1, 0)}))},
		{"result below 64 as an offset", guard(strncasestr, func(a *ebpf.Assembler) {
			a.Emit(cat(args, list{call(strncasestr)})...)
			a.Jump(ebpf.JgtImm(cR0, 63, 0), "out")
			a.Emit(cat(value(cR1), list{ebpf.Add64Reg(cR1, cR0), ebpf.LdxB(cR0, cR1, 0)})...)
		})},
		{"result returned", guard(strncasestr, emit(args, list{call(strncasestr), ebpf.Exit()}))},
		{"reads R1 after the call", guard(strncasestr, emit(args, list{call(strncasestr), ebpf.Mov64Reg(cR0, cR1)}))},
		{"reads R8 after the call", guard(strncasestr, emit(args, list{call(strncasestr), ebpf.Mov64Reg(cR0, cR8)}))},

		{"iterator", guard(iterNew, iter)},
		{"iterator, not tested", func(a *ebpf.Assembler) { iter(a); a.Emit(ret0...) }},

		{"address of a function that is there, bad load where it is 0", func(a *ebpf.Assembler) {
			a.Emit(addr(cR8, iterNew))
			a.Jump(ebpf.JneImm(cR8, 0, 0), "out")
			a.Emit(bad...)
			a.Label("out")
			a.Emit(ret0...)
		}},
		{"address of a function that is there, bad load where it is not 0", guard(iterNew, emit(bad))},
		{"address of bpf_strncasestr, bad load where it is not 0", guard(strncasestr, emit(bad))},
		{"address of bpf_strncasestr, bad load where it is 0", func(a *ebpf.Assembler) {
			a.Emit(addr(cR8, strncasestr))
			a.Jump(ebpf.JneImm(cR8, 0, 0), "out")
			a.Emit(bad...)
			a.Label("out")
			a.Emit(ret0...)
		}},
		{"address", emit(list{addr(cR8, iterNew)}, ret0)},
		{"address of a function that is no kfunc", emit(list{addr(cR8, plain)}, ret0)},
		{"address of a function that is no kfunc, tested", guard(plain, emit(nil))},
		{"address returned", emit(list{addr(cR0, iterNew), ebpf.Exit()})},
		{"address loaded from", emit(list{addr(cR8, iterNew), ebpf.LdxB(cR0, cR8, 0)}, ret0)},
		{"address stored to", emit(list{addr(cR8, iterNew), ebpf.StB(cR8, 0, 0)}, ret0)},
		{"address multiplied", emit(list{addr(cR8, iterNew), ebpf.Mul64Imm(cR8, 2)}, ret0)},
		{"address moved", emit(list{addr(cR8, iterNew), ebpf.Add64Imm(cR8, 8)}, ret0)},
		{"address moved, then tested", func(a *ebpf.Assembler) {
			a.Emit(addr(cR8, iterNew), ebpf.Add64Imm(cR8, 8))
			a.Jump(ebpf.JeqImm(cR8, 0, 0), "out")
			a.Label("out")
			a.Emit(ret0...)
		}},
		{"address moved by an unknown number", emit(list{ebpf.CallImm(ebpf.HelperGetPrandomU32), addr(cR8, iterNew), ebpf.Add64Reg(cR8, cR0)}, ret0)},
		{"address compared with 1", func(a *ebpf.Assembler) {
			a.Emit(addr(cR8, iterNew))
			a.Jump(ebpf.JeqImm(cR8, 1, 0), "out")
			a.Label("out")
			a.Emit(ret0...)
		}},
		{"address compared as a number", func(a *ebpf.Assembler) {
			a.Emit(addr(cR8, iterNew))
			a.Jump(ebpf.JgtImm(cR8, 1, 0), "out")
			a.Label("out")
			a.Emit(ret0...)
		}},
		{"low half of the address", emit(list{addr(cR8, iterNew), ebpf.Mov32Reg(cR0, cR8)}, ret0)},
		{"address stored in a map", emit(list{addr(cR8, iterNew)}, value(cR1), list{ebpf.StxDW(cR1, cR8, 0)}, ret0)},
		{"address through the stack", func(a *ebpf.Assembler) {
			a.Emit(addr(cR8, iterNew), ebpf.StxDW(cR10, cR8, -8), ebpf.LdxDW(cR9, cR10, -8))
			a.Jump(ebpf.JeqImm(cR9, 0, 0), "out")
			a.Label("out")
			a.Emit(ret0...)
		}},
		{"address for the memory of a helper", emit(list{addr(cR2, iterNew), ebpf.LdMapFD(cR1, 0), ebpf.CallImm(ebpf.HelperMapLookupElem)}, ret0)},
		{"address for the memory of a helper that takes 0 bytes", emit(value(cR1), list{ebpf.Mov64Imm(cR2, 0), addr(cR3, iterNew), ebpf.CallImm(ebpf.HelperProbeReadKernel)}, ret0)},
		{"address of 0 bytes to print", emit(list{addr(cR1, iterNew), ebpf.Mov64Imm(cR2, 0), ebpf.CallImm(ebpf.HelperTracePrintk)}, ret0)},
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
			p, res, err := LoadProgram(ProgramSpec{Type: h.typ, AttachType: uint32(h.attach), License: "GPL",
				Instructions: linkFunctions(insns, externs, vmlinux), Maps: specs, AttachBTFID: id, Flags: h.flags}, WithLogLevel(1))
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
				GPL: true, Flags: h.flags, Maps: models, Externs: externs}, verifier.WithKernel(k), verifier.WithKernelBTF(vmlinux))
			verdict := "agreed"
			switch {
			case errors.Is(err, verifier.ErrNotImplemented):
				verdict = "not judged"
			case (err == nil) != accepts:
				verdict = "DISAGREE"
				t.Errorf("%s, %s: the kernel accepts=%v, the verifier says %v; %s", h.name, c.name, accepts, errOrOK(err), why)
			}
			t.Logf("CILH trace %s [%s; %s] accepts=%v, %s: verifier: %v; %s", rel, h.name, c.name, accepts, verdict, errOrOK(err), why)
		}
	}
}

// linkFunctions resolves the calls and the addresses of kernel functions in
// insns as libbpf does. A weak function that the kernel lacks gets the address
// 0, and a call of it becomes one of a helper that does not exist.
func linkFunctions(insns []ebpf.Instruction, externs []ebpf.Extern, vmlinux *btf.Spec) []ebpf.Instruction {
	const noHelper = 2002000000
	out := append([]ebpf.Instruction(nil), insns...)
	for i, in := range out {
		isCall := in.Op == ebpf.OpCall && in.Src == ebpf.CallKfunc
		if !isCall && (in.Op != ebpf.OpLdImm64 || in.Src != ebpf.PseudoBTFID) {
			continue
		}
		f := vmlinux.Func(externs[in.Imm].Name)
		switch {
		case f != nil:
			out[i].Imm, out[i].Imm64 = int32(f.ID), uint64(f.ID) //nolint:gosec // a BTF type ID
		case isCall:
			out[i].Src, out[i].Imm = 0, noHelper
		default:
			out[i].Src, out[i].Imm, out[i].Imm64 = 0, 0, 0
		}
		if isCall {
			out[i].Imm64 = 0
		}
	}
	return out
}
