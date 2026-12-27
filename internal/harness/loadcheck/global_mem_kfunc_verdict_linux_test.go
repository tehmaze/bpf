//go:build linux

package loadcheck

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/verifier"
	"github.com/tehmaze/bpf/kernel"
)

// TestOraclePacketMemory gives packet memory, or a slice of it, to a kfunc, a
// global function and a helper that may write it or move the packet, in
// program types that may and may not write packets.
func TestOraclePacketMemory(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	vmlinux, err := btf.LoadFile(btf.KernelPath)
	if err != nil {
		t.Skipf("the kernel has no BTF: %v", err)
	}
	var externs []ebpf.Extern
	call := map[string]ebpf.Instruction{}
	for i, name := range []string{"bpf_dynptr_from_skb", "bpf_dynptr_slice", "bpf_dynptr_slice_rdwr"} {
		if vmlinux.Func(name) == nil {
			t.Skipf("Linux %s has no %s", rel, name)
		}
		externs = append(externs, ebpf.Extern{Name: name, Kind: ebpf.ExternKfunc})
		call[name] = ebpf.Instruction{Op: ebpf.OpCall, Src: ebpf.CallKfunc, Imm: int32(i)} //nolint:gosec // a small index
	}

	dynptr := func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(cR1, cR6), ebpf.Mov64Imm(cR2, 0), ebpf.Mov64Reg(cR3, cR10), ebpf.Add64Imm(cR3, -16),
			call["bpf_dynptr_from_skb"])
	}
	// packet leaves a packet of at least 8 bytes in R7.
	packet := func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxW(cR7, cR6, 76), ebpf.LdxW(cR8, cR6, 80), ebpf.Mov64Reg(cR1, cR7), ebpf.Add64Imm(cR1, 8))
		a.Jump(ebpf.JgtReg(cR1, cR8, 0), "out")
	}
	// slice calls a slice kfunc for 8 bytes with the buffer that R3 holds.
	slice := func(a *ebpf.Assembler, name string) {
		a.Emit(ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -16), ebpf.Mov64Imm(cR2, 0), ebpf.Mov64Imm(cR4, 8), call[name])
	}
	// taken leaves a slice of 8 bytes in R7.
	taken := func(a *ebpf.Assembler, name string) {
		dynptr(a)
		a.Emit(ebpf.StDW(cR10, -24, 0), ebpf.Mov64Reg(cR3, cR10), ebpf.Add64Imm(cR3, -24))
		slice(a, name)
		a.Jump(ebpf.JeqImm(cR0, 0, 0), "out")
		a.Emit(ebpf.Mov64Reg(cR7, cR0))
	}
	// pass calls the global function with R7.
	pass := func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(cR1, cR7))
		a.Call("global")
	}
	keep := func(*ebpf.Assembler) {}
	// other calls the global function with stack memory, for the programs
	// that would otherwise not call it.
	other := func(a *ebpf.Assembler) {
		a.Emit(ebpf.StDW(cR10, -32, 0), ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -32))
		a.Call("global")
	}
	// moves makes the function one that may move the packet, in code that no
	// run reaches.
	moves := func(f *ebpf.Assembler) {
		f.Emit(ebpf.Mov64Imm(cR0, 0))
		f.Jump(ebpf.JeqImm(cR0, 0, 0), "fout")
		f.Emit(ebpf.Mov64Imm(cR2, 0), ebpf.CallImm(ebpf.HelperSkbPullData))
	}

	cases := []struct {
		name         string
		caller, body func(*ebpf.Assembler)
	}{
		{"packet as the buffer of a slice", func(a *ebpf.Assembler) {
			dynptr(a)
			packet(a)
			a.Emit(ebpf.Mov64Reg(cR3, cR7))
			slice(a, "bpf_dynptr_slice")
			other(a)
		}, keep},
		{"packet as the buffer of a writable slice", func(a *ebpf.Assembler) {
			dynptr(a)
			packet(a)
			a.Emit(ebpf.Mov64Reg(cR3, cR7))
			slice(a, "bpf_dynptr_slice_rdwr")
			other(a)
		}, keep},
		{"writable slice to a global function", func(a *ebpf.Assembler) {
			taken(a, "bpf_dynptr_slice_rdwr")
			pass(a)
		}, keep},
		{"read-only slice to a global function", func(a *ebpf.Assembler) {
			taken(a, "bpf_dynptr_slice")
			pass(a)
		}, keep},
		{"packet to a global function that moves it", func(a *ebpf.Assembler) {
			packet(a)
			pass(a)
		}, moves},
		{"writable slice to a global function that moves the packet", func(a *ebpf.Assembler) {
			taken(a, "bpf_dynptr_slice_rdwr")
			pass(a)
		}, moves},
		{"slice stored into the packet", func(a *ebpf.Assembler) {
			taken(a, "bpf_dynptr_slice")
			a.Emit(ebpf.Mov64Reg(cR1, cR6), ebpf.Mov64Imm(cR2, 0), ebpf.Mov64Reg(cR3, cR7), ebpf.Mov64Imm(cR4, 8),
				ebpf.Mov64Imm(cR5, 0), ebpf.CallImm(ebpf.HelperSkbStoreBytes))
			other(a)
		}, keep},
		{"packet stored into the packet", func(a *ebpf.Assembler) {
			packet(a)
			a.Emit(ebpf.Mov64Reg(cR1, cR6), ebpf.Mov64Imm(cR2, 0), ebpf.Mov64Reg(cR3, cR7), ebpf.Mov64Imm(cR4, 8),
				ebpf.Mov64Imm(cR5, 0), ebpf.CallImm(ebpf.HelperSkbStoreBytes))
			other(a)
		}, keep},
	}

	for _, env := range []string{"sched_cls", "sk_skb", "cgroup_skb", "lwt_in", "lwt_out", "lwt_xmit", "lwt_seg6local"} {
		e := cilEnvNamed(env)
		for _, c := range cases {
			b := btfBase()
			u64 := b.add("u64", kernel.BTFInt, false, 0, 8, 64)
			ptr := b.add("", kernel.BTFPtr, false, 0, u64)
			mainProto := b.add("", kernel.BTFFuncProto, false, 0, 1)
			proto := b.add("", kernel.BTFFuncProto, false, 1, 1, b.name("p"), ptr)
			mainID := b.add("main", kernel.BTFFunc, false, 1, mainProto)
			fn := b.add("global", kernel.BTFFunc, false, 1, proto)

			var a, f ebpf.Assembler
			a.Emit(ebpf.Mov64Reg(cR6, cR1))
			c.caller(&a)
			a.Label("out")
			a.Emit(ebpf.Mov64Imm(cR0, 0), ebpf.Exit())
			f.Label("global")
			c.body(&f)
			f.Label("fout")
			f.Emit(ebpf.Mov64Imm(cR0, 0), ebpf.Exit())
			tail, err := f.Assemble()
			if err != nil {
				t.Fatal(err)
			}
			a.Label("global")
			a.Emit(tail...)
			insns, err := a.Assemble()
			if err != nil {
				t.Fatal(err)
			}
			n, total := 0, 0
			for _, in := range tail {
				n += in.Slots()
			}
			for _, in := range insns {
				total += in.Slots()
			}
			blob := b.bytes()
			start := uint32(total - n) //nolint:gosec // a few instructions
			p, res, err := LoadProgram(ProgramSpec{Type: e.typ, License: "GPL", Instructions: linkFunctions(insns, externs, vmlinux), BTF: blob,
				FuncInfo: []FuncInfo{{InsnOff: 0, TypeID: mainID}, {InsnOff: start, TypeID: fn}}}, WithLogLevel(1))
			if err != nil {
				t.Fatal(err)
			}
			accepts, why := p != nil, ""
			if accepts {
				_ = p.Close()
			} else {
				why = tailLog(res.Log, 3)
			}
			spec, err := btf.Parse(blob)
			if err != nil {
				t.Fatal(err)
			}
			_, err = verifier.Verify(&verifier.Program{Instructions: insns, Type: e.typ, GPL: true, BTF: spec, Externs: externs,
				FuncInfo: []btf.FuncInfo{{InsnOff: 0, TypeID: mainID}, {InsnOff: start, TypeID: fn}}},
				verifier.WithKernel(k), verifier.WithKernelBTF(vmlinux))
			verdict := "agreed"
			switch {
			case errors.Is(err, verifier.ErrNotImplemented):
				verdict = "not judged"
			case accepts && err != nil && (c.name == "packet as the buffer of a slice" || c.name == "packet as the buffer of a writable slice"):
				verdict = "stricter"
			case (err == nil) != accepts:
				verdict = "DISAGREE"
				t.Errorf("%s, %s: the kernel accepts=%v, the verifier says %v; %s", env, c.name, accepts, errOrOK(err), why)
			}
			t.Logf("CILH pkt %s [%s; %s] accepts=%v, %s: verifier: %v; %s", rel, env, c.name, accepts, verdict, errOrOK(err), why)
		}
	}
}
