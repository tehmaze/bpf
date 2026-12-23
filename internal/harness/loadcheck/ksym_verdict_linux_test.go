//go:build linux

package loadcheck

import (
	"cmp"
	"errors"
	"fmt"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
)

// ksHook is a kind of program that the ksym programs run as.
type ksHook struct {
	name   string
	typ    progs.Type
	attach progs.AttachType
	target string

	// license is the one of the program, GPL if it is empty.
	license string
}

var ksHooks = []ksHook{
	{"fentry", progs.TypeTracing, progs.AttachTraceFentry, "bpf_fentry_test1", ""},
	{"fexit", progs.TypeTracing, progs.AttachTraceFexit, "bpf_fentry_test1", ""},
	{"lsm", progs.TypeLSM, progs.AttachLSMMAC, "file_open", ""},
	{"sched_cls", progs.TypeSchedCLS, 0, "", ""},
	{"sched_cls,MIT", progs.TypeSchedCLS, 0, "", "MIT"},
	{"kprobe", progs.TypeKprobe, 0, "", ""},
	{"tracepoint", progs.TypeTracepoint, 0, "", ""},
	{"raw_tracepoint", progs.TypeRawTracepoint, 0, "", ""},
	{"perf_event", progs.TypePerfEvent, 0, "", ""},
	{"xdp", progs.TypeXDP, 0, "", ""},
	{"socket_filter", progs.TypeSocketFilter, 0, "", ""},
}

// ksEnv is what a ksym program is written with.
type ksEnv struct {
	*ebpf.Assembler

	// ksym loads the address of the variable into a register.
	ksym func(r ebpf.Register)
}

type ksPart func(e *ksEnv)

func ksEmit(insns ...ebpf.Instruction) ksPart { return func(e *ksEnv) { e.Emit(insns...) } }

func ksSeq(parts ...ksPart) ksPart {
	return func(e *ksEnv) {
		for _, p := range parts {
			p(e)
		}
	}
}

// checkKsym loads one program and compares the verdicts. A jump to "out"
// ends the program.
func checkKsym(t *testing.T, k bpf.KernelVersion, rel string, vmlinux *btf.Spec, h ksHook, v *btf.Type, name string, main ksPart) {
	t.Helper()
	var a ebpf.Assembler
	var sites []int
	env := &ksEnv{Assembler: &a}
	env.ksym = func(r ebpf.Register) {
		sites = append(sites, a.Len())
		a.Emit(ebpf.Instruction{Op: ebpf.OpLdImm64, Dst: r, Src: ebpf.PseudoBTFID})
	}
	a.Emit(ebpf.Mov64Reg(cR6, cR1))
	main(env)
	a.Label("out")
	a.Emit(ebpf.Mov64Imm(cR0, 0), ebpf.Exit())
	insns, err := a.Assemble()
	if err != nil {
		t.Fatal(err)
	}
	forKernel := append([]ebpf.Instruction(nil), insns...)
	n := 0
	for i := range forKernel {
		if forKernel[i].Op == ebpf.OpLdImm64 && forKernel[i].Src == ebpf.PseudoBTFID {
			forKernel[i].Imm, forKernel[i].Imm64 = int32(v.ID), uint64(v.ID) //nolint:gosec // a BTF id
			n++
		}
	}
	if n != len(sites) {
		t.Fatalf("%s: %d ksym loads, want %d", name, n, len(sites))
	}
	license := cmp.Or(h.license, "GPL")
	spec := ProgramSpec{Type: h.typ, AttachType: uint32(h.attach), License: license, Instructions: forKernel,
		Maps: []MapSpec{{Name: "a", Type: maps.TypeArray, KeySize: 4, ValueSize: 64, MaxEntries: 1},
			{Name: "rb", Type: maps.TypeRingBuf, MaxEntries: 4096}}}
	if h.target != "" {
		target := h.target
		if h.typ == progs.TypeLSM {
			target = "bpf_lsm_" + target
		}
		f := vmlinux.Func(target)
		if f == nil {
			t.Logf("no function %s", target)
			return
		}
		spec.AttachBTFID = f.ID
	}
	p, res, err := LoadProgram(spec, WithLogLevel(1))
	if err != nil {
		t.Fatal(err)
	}
	accepts, why := p != nil, ""
	if accepts {
		_ = p.Close()
	} else if why = tailLog(res.Log, 2); res.Log == "" {
		why = fmt.Sprintf("no log, %v", res.Errno)
	}
	_, err = verifier.Verify(&verifier.Program{Instructions: insns, Type: h.typ, AttachType: h.attach, AttachTo: h.target, GPL: license == "GPL",
		Externs: []ebpf.Extern{{Name: v.Name, Kind: ebpf.ExternKsym, Weak: true, Typed: true}},
		Maps: []verifier.MapSpec{{Name: "a", Type: maps.TypeArray, KeySize: 4, ValueSize: 64, MaxEntries: 1},
			{Name: "rb", Type: maps.TypeRingBuf, MaxEntries: 4096}},
	}, verifier.WithKernel(k), verifier.WithKernelBTF(vmlinux))
	verdict := "agreed"
	switch {
	case errors.Is(err, verifier.ErrNotImplemented):
		verdict = "not judged"
	case (err == nil) != accepts:
		verdict = "DISAGREE"
		t.Errorf("%s, %s of %s: the kernel accepts=%v, the verifier says %v; %s", h.name, name, v.Name, accepts, errOrOK(err), why)
	}
	t.Logf("CILH ksym %s [%s %s; %s] accepts=%v, %s: verifier: %v; %s", rel, h.name, v.Name, name, accepts, verdict, errOrOK(err), why)
}

// TestOracleKsym uses the per-CPU variables of the kernel.
func TestOracleKsym(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	if !k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 10}) {
		t.Skipf("needs Linux 5.10, this is %v", k)
	}
	vmlinux := kernelBTF(t)
	this := ksSeq(func(e *ksEnv) { e.ksym(cR1) }, ksEmit(ebpf.CallImm(ebpf.HelperThisCPUPtr)))
	per := func(cpu int32) ksPart {
		return ksSeq(func(e *ksEnv) { e.ksym(cR1) }, ksEmit(ebpf.Mov64Imm(cR2, cpu), ebpf.CallImm(ebpf.HelperPerCPUPtr)))
	}
	null := func(r ebpf.Register) ksPart {
		return func(e *ksEnv) { e.Jump(ebpf.JeqImm(r, 0, 0), "out") }
	}
	bad := ksEmit(ebpf.Mov64Imm(cR3, 0), ebpf.LdxDW(cR3, cR3, 0))
	addr := func(r ebpf.Register) ksPart { return func(e *ksEnv) { e.ksym(r) } }
	type use struct {
		name string
		main ksPart
	}
	uses := []use{
		{"the address", addr(cR1)},
		{"the address as a number", ksSeq(addr(cR1), ksEmit(ebpf.LdMapValue(cR2, 0, 0), ebpf.StxDW(cR2, cR1, 0)))},
		{"the address spilled and passed", ksSeq(addr(cR1), ksEmit(ebpf.StxDW(cR10, cR1, -8), ebpf.LdxDW(cR1, cR10, -8), ebpf.CallImm(ebpf.HelperThisCPUPtr), ebpf.LdxB(cR1, cR0, 0)))},
		{"a store through the address", ksSeq(addr(cR1), ksEmit(ebpf.StB(cR1, 0, 0)))},
		{"this CPU, nothing", this},
		{"this CPU after a null check of the address", ksSeq(addr(cR1), null(cR1), ksEmit(ebpf.CallImm(ebpf.HelperThisCPUPtr), ebpf.LdxB(cR1, cR0, 0)))},
		{"a bad load where the address is null", ksSeq(addr(cR1), func(e *ksEnv) { e.Jump(ebpf.JneImm(cR1, 0, 0), "out") }, bad)},
		{"a bad load where the address is not null", ksSeq(addr(cR1), null(cR1), bad)},
		{"a bad load where this CPU's is null", ksSeq(this, func(e *ksEnv) { e.Jump(ebpf.JneImm(cR0, 0, 0), "out") }, bad)},
		{"a bad load where another CPU's is null", ksSeq(per(0), func(e *ksEnv) { e.Jump(ebpf.JneImm(cR0, 0, 0), "out") }, bad)},
		{"this CPU, address moved", ksSeq(addr(cR1), ksEmit(ebpf.Add64Imm(cR1, 4), ebpf.CallImm(ebpf.HelperThisCPUPtr)))},
		{"this CPU, address moved by zero", ksSeq(addr(cR1), ksEmit(ebpf.Add64Imm(cR1, 0), ebpf.CallImm(ebpf.HelperThisCPUPtr)))},
		{"this CPU, address moved and moved back", ksSeq(addr(cR1), ksEmit(ebpf.Add64Imm(cR1, 4), ebpf.Add64Imm(cR1, -4), ebpf.CallImm(ebpf.HelperThisCPUPtr)))},
		{"another CPU, address moved", ksSeq(addr(cR1), ksEmit(ebpf.Mov64Imm(cR2, 0), ebpf.Add64Imm(cR1, 4), ebpf.CallImm(ebpf.HelperPerCPUPtr)))},
		{"another CPU of zero", ksSeq(addr(cR2), ksEmit(ebpf.Mov64Imm(cR1, 0), ebpf.Mov64Imm(cR2, 0), ebpf.CallImm(ebpf.HelperPerCPUPtr)))},
		{"another CPU, no CPU given", ksSeq(ksEmit(ebpf.CallImm(ebpf.HelperKtimeGetNS)), addr(cR1), ksEmit(ebpf.CallImm(ebpf.HelperPerCPUPtr)))},
		{"another CPU, a store after the check", ksSeq(per(0), null(cR0), ksEmit(ebpf.StB(cR0, 0, 0)))},
		{"another CPU, a copy checked", ksSeq(per(0), ksEmit(ebpf.Mov64Reg(cR7, cR0)), null(cR7), ksEmit(ebpf.LdxB(cR1, cR0, 0)))},
		{"another CPU, another call checked", ksSeq(per(0), ksEmit(ebpf.Mov64Reg(cR7, cR0)), per(0), null(cR7), ksEmit(ebpf.LdxB(cR1, cR0, 0)))},
		{"a bad load where ring buffer memory is null again", ksSeq(ksEmit(ebpf.LdMapFD(cR1, 1), ebpf.Mov64Imm(cR2, 8), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperRingbufReserve)), null(cR0),
			ksEmit(ebpf.Mov64Reg(cR7, cR0), ebpf.Mov64Reg(cR1, cR0), ebpf.Mov64Imm(cR2, 0), ebpf.CallImm(ebpf.HelperKtimeGetNS)),
			func(e *ksEnv) { e.Jump(ebpf.JneImm(cR7, 0, 0), "discard") }, bad,
			func(e *ksEnv) { e.Label("discard") }, ksEmit(ebpf.Mov64Reg(cR1, cR7), ebpf.Mov64Imm(cR2, 0), ebpf.CallImm(ebpf.HelperRingbufDiscard)))},
		{"this CPU, twice", ksSeq(this, ksEmit(ebpf.Mov64Reg(cR1, cR0), ebpf.CallImm(ebpf.HelperThisCPUPtr)))},
		{"this CPU of zero", ksSeq(addr(cR2), ksEmit(ebpf.Mov64Imm(cR1, 0), ebpf.CallImm(ebpf.HelperThisCPUPtr)))},
		{"this CPU of a number", ksSeq(ksEmit(ebpf.CallImm(ebpf.HelperKtimeGetNS), ebpf.Mov64Reg(cR1, cR0)), addr(cR2), ksEmit(ebpf.CallImm(ebpf.HelperThisCPUPtr)))},
		{"this CPU of the stack", ksSeq(addr(cR2), ksEmit(ebpf.Mov64Reg(cR1, cR10), ebpf.CallImm(ebpf.HelperThisCPUPtr)))},
		{"this CPU of a map value", ksSeq(addr(cR2), ksEmit(ebpf.LdMapValue(cR1, 0, 0), ebpf.CallImm(ebpf.HelperThisCPUPtr)))},
		{"this CPU of the context", ksSeq(addr(cR2), ksEmit(ebpf.Mov64Reg(cR1, cR6), ebpf.CallImm(ebpf.HelperThisCPUPtr)))},
		{"this CPU of nothing", ksSeq(ksEmit(ebpf.CallImm(ebpf.HelperKtimeGetNS)), addr(cR2), ksEmit(ebpf.CallImm(ebpf.HelperThisCPUPtr)))},
		{"the address or zero to this CPU", ksSeq(ksEmit(ebpf.CallImm(ebpf.HelperKtimeGetNS), ebpf.Mov64Imm(cR1, 0)), func(e *ksEnv) {
			e.Jump(ebpf.JeqImm(cR0, 7, 0), "join")
			e.ksym(cR1)
			e.Label("join")
		}, ksEmit(ebpf.CallImm(ebpf.HelperThisCPUPtr)))},
		{"another CPU, nothing", per(0)},
		{"another CPU, not checked", ksSeq(per(0), ksEmit(ebpf.LdxB(cR1, cR0, 0)))},
		{"another CPU, checked", ksSeq(per(0), null(cR0), ksEmit(ebpf.LdxB(cR1, cR0, 0)))},
		{"CPU -1, checked", ksSeq(per(-1), null(cR0), ksEmit(ebpf.LdxB(cR1, cR0, 0)))},
		{"a CPU of any number, checked", ksSeq(ksEmit(ebpf.CallImm(ebpf.HelperKtimeGetNS), ebpf.Mov64Reg(cR2, cR0)), addr(cR1), ksEmit(ebpf.CallImm(ebpf.HelperPerCPUPtr)), null(cR0), ksEmit(ebpf.LdxB(cR1, cR0, 0)))},
		{"a CPU that is a pointer", ksSeq(ksEmit(ebpf.Mov64Reg(cR2, cR10)), addr(cR1), ksEmit(ebpf.CallImm(ebpf.HelperPerCPUPtr)))},
		{"this CPU's as a number", ksSeq(this, ksEmit(ebpf.LdMapValue(cR2, 0, 0), ebpf.StxDW(cR2, cR0, 0)))},
		{"this CPU's after a check", ksSeq(this, null(cR0), ksEmit(ebpf.LdxB(cR1, cR0, 0)))},
		{"this CPU's spilled", ksSeq(this, ksEmit(ebpf.StxDW(cR10, cR0, -8), ebpf.LdxDW(cR1, cR10, -8), ebpf.LdxB(cR1, cR1, 0)))},
		{"this CPU's moved", ksSeq(this, ksEmit(ebpf.Add64Imm(cR0, 1), ebpf.LdxB(cR1, cR0, 0)))},
		{"this CPU's moved back", ksSeq(this, ksEmit(ebpf.Add64Imm(cR0, 1), ebpf.LdxB(cR1, cR0, -1)))},
		{"this CPU's moved by a number", ksSeq(this, ksEmit(ebpf.Mov64Reg(cR7, cR0), ebpf.CallImm(ebpf.HelperKtimeGetNS), ebpf.And64Imm(cR0, 1), ebpf.Add64Reg(cR7, cR0), ebpf.LdxB(cR1, cR7, 0)))},
		{"this CPU's added to", ksSeq(this, ksEmit(ebpf.Mov64Imm(cR1, 1), ebpf.AtomicAdd32(cR0, cR1, 0)))},
		{"this CPU's from another use", ksSeq(this, ksEmit(ebpf.Mov64Reg(cR7, cR0)), this, ksEmit(ebpf.LdxB(cR1, cR7, 0), ebpf.LdxB(cR1, cR0, 0)))},
		{"probe_read_kernel from this CPU's", ksSeq(this, ksEmit(ebpf.Mov64Reg(cR3, cR0), ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -8), ebpf.Mov64Imm(cR2, 4), ebpf.CallImm(ebpf.HelperProbeReadKernel)))},
		{"probe_read_kernel from the address", ksSeq(addr(cR3), ksEmit(ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -8), ebpf.Mov64Imm(cR2, 4), ebpf.CallImm(ebpf.HelperProbeReadKernel)))},
		{"probe_read_kernel into this CPU's", ksSeq(this, ksEmit(ebpf.Mov64Reg(cR1, cR0), ebpf.Mov64Imm(cR2, 4), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperProbeReadKernel)))},
		{"a lookup with this CPU's as the key", ksSeq(this, ksEmit(ebpf.LdMapFD(cR1, 0), ebpf.Mov64Reg(cR2, cR0), ebpf.CallImm(ebpf.HelperMapLookupElem)))},
	}
	for _, off := range []int16{-1, 0, 2, 4, 8, 12, 16, 32, 60, 0x7ff8} {
		for size, in := range map[int][3]ebpf.Instruction{
			1: {ebpf.LdxB(cR1, cR1, off), ebpf.LdxB(cR1, cR0, off), ebpf.StB(cR0, off, 0)},
			2: {ebpf.LdxH(cR1, cR1, off), ebpf.LdxH(cR1, cR0, off), ebpf.StH(cR0, off, 0)},
			4: {ebpf.LdxW(cR1, cR1, off), ebpf.LdxW(cR1, cR0, off), ebpf.StW(cR0, off, 0)},
			8: {ebpf.LdxDW(cR1, cR1, off), ebpf.LdxDW(cR1, cR0, off), ebpf.StDW(cR0, off, 0)},
		} {
			zero := in[1]
			zero.Off = 0
			uses = append(uses,
				use{fmt.Sprintf("a load of %d at %d of the address", size, off), ksSeq(addr(cR1), ksEmit(in[0]))},
				use{fmt.Sprintf("a load of %d at %d of this CPU's", size, off), ksSeq(this, ksEmit(in[1]))},
				use{fmt.Sprintf("a load of %d at 0 of this CPU's moved by %d", size, off), ksSeq(this, ksEmit(ebpf.Add64Imm(cR0, int32(off)), zero))},
				use{fmt.Sprintf("a store of %d at %d of this CPU's", size, off), ksSeq(this, ksEmit(in[2]))})
		}
	}
	for _, name := range []string{"__preempt_count", "pcpu_hot", "local_interrupt_disable_state", "bpf_prog_active", "runqueues", "current_task", "irq_stat", "fixed_percpu_data"} {
		vs := vmlinux.TypesByName(name, btf.KindVar)
		if len(vs) != 1 {
			t.Logf("%s: %d variables %s", rel, len(vs), name)
			continue
		}
		v := vmlinux.Strip(vs[0].Ref)
		size, _ := vmlinux.Sizeof(vs[0].Ref)
		t.Logf("%s: %s is %v %q of %d bytes", rel, name, v.Kind, v.Name, size)
		for i, h := range ksHooks {
			// The variables that differ in no way that matters run in the
			// first hooks only.
			if i > 2 && name != "pcpu_hot" && name != "current_task" && name != "bpf_prog_active" && name != "runqueues" {
				continue
			}
			for _, u := range uses {
				checkKsym(t, k, rel, vmlinux, h, vs[0], u.name, u.main)
			}
		}
	}
}

// TestOracleLSMReturn returns numbers that comparisons bound from an LSM
// program.
func TestOracleLSMReturn(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	if !k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 10}) {
		t.Skipf("needs Linux 5.10, this is %v", k)
	}
	vmlinux := kernelBTF(t)
	vs := vmlinux.TypesByName("bpf_prog_active", btf.KindVar)
	if len(vs) != 1 {
		t.Fatalf("%d variables bpf_prog_active", len(vs))
	}
	type bound struct {
		op  func(ebpf.Register, int32, int16) ebpf.Instruction
		imm int32
	}
	for _, tc := range []struct {
		name string
		load ebpf.Instruction
		// The program returns zero where one of these jumps is taken.
		bounds []bound
		shift  int32
	}{
		{"any number", ebpf.LdxDW(cR7, cR1, 0), nil, 0},
		{"-4095 to 0", ebpf.LdxDW(cR7, cR1, 0), []bound{{ebpf.JsltImm, -4095}, {ebpf.JsgtImm, 0}}, 0},
		{"-4096 to 0", ebpf.LdxDW(cR7, cR1, 0), []bound{{ebpf.JsltImm, -4096}, {ebpf.JsgtImm, 0}}, 0},
		{"-4095 to 1", ebpf.LdxDW(cR7, cR1, 0), []bound{{ebpf.JsltImm, -4095}, {ebpf.JsgtImm, 1}}, 0},
		{"-4095 to -1", ebpf.LdxDW(cR7, cR1, 0), []bound{{ebpf.JsltImm, -4095}, {ebpf.JsgtImm, -1}}, 0},
		{"-4095 and up", ebpf.LdxDW(cR7, cR1, 0), []bound{{ebpf.JsltImm, -4095}}, 0},
		{"0 and down", ebpf.LdxDW(cR7, cR1, 0), []bound{{ebpf.JsgtImm, 0}}, 0},
		{"-4095 to 0 of the upper half", ebpf.LdxDW(cR7, cR1, 0), []bound{{ebpf.JsltImm, -4095}, {ebpf.JsgtImm, 0}}, 32},
		{"-4096 to 0 of the upper half", ebpf.LdxDW(cR7, cR1, 0), []bound{{ebpf.JsltImm, -4096}, {ebpf.JsgtImm, 0}}, 32},
		{"-4095 to 0 in 32 bits", ebpf.LdxW(cR7, cR1, 0), []bound{{ebpf.Jslt32Imm, -4095}, {ebpf.Jsgt32Imm, 0}}, 0},
	} {
		for _, target := range []string{"file_open", "bprm_check_security", "socket_bind"} {
			h := ksHook{"lsm/" + target, progs.TypeLSM, progs.AttachLSMMAC, target, ""}
			checkKsym(t, k, rel, vmlinux, h, vs[0], "return "+tc.name, func(e *ksEnv) {
				e.Emit(ebpf.LdMapValue(cR1, 0, 0))
				e.Emit(tc.load)
				if tc.shift != 0 {
					e.Emit(ebpf.Arsh64Imm(cR7, tc.shift))
				}
				for _, b := range tc.bounds {
					e.Jump(b.op(cR7, b.imm, 0), "out")
				}
				e.Emit(ebpf.CallImm(ebpf.HelperKtimeGetNS))
				e.Jump(ebpf.JeqImm(cR0, 7, 0), "out")
				e.Emit(ebpf.Mov64Reg(cR0, cR7), ebpf.Exit())
			})
		}
	}
}
