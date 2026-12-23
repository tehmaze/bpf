//go:build linux

package loadcheck

import (
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
)

// TestOracleTaskVMAIterator runs open-coded iterators over the memory areas of
// a task.
func TestOracleTaskVMAIterator(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	if !k.AtLeast(bpf.KernelVersion{Major: 6, Minor: 6}) {
		t.Skipf("needs Linux 6.6, this is %v", k)
	}
	vmlinux := kernelBTF(t)
	specs := []MapSpec{{Name: "a", Type: maps.TypeArray, KeySize: 4, ValueSize: 64, MaxEntries: 1}}
	externs := []ebpf.Extern{
		{Name: "bpf_iter_task_vma_new", Kind: ebpf.ExternKfunc, Weak: true},
		{Name: "bpf_iter_task_vma_next", Kind: ebpf.ExternKfunc, Weak: true},
		{Name: "bpf_iter_task_vma_destroy", Kind: ebpf.ExternKfunc, Weak: true},
		{Name: "bpf_iter_num_new", Kind: ebpf.ExternKfunc, Weak: true},
		{Name: "bpf_iter_num_next", Kind: ebpf.ExternKfunc, Weak: true},
		{Name: "bpf_iter_num_destroy", Kind: ebpf.ExternKfunc, Weak: true},
		{Name: "bpf_iter_task_vma_new", Kind: ebpf.ExternKsym, Weak: true},
	}
	const vmaNew, vmaNext, vmaDestroy, numNew, numNext, numDestroy, vmaAddr = 0, 1, 2, 3, 4, 5, 6
	start, file, mm := structMember(t, vmlinux, "vm_area_struct", "vm_start"), structMember(t, vmlinux, "vm_area_struct", "vm_file"), structMember(t, vmlinux, "vm_area_struct", "vm_mm")
	leader := structMember(t, vmlinux, "task_struct", "group_leader")

	call := func(fn int32) ebpf.Instruction {
		return ebpf.Instruction{Op: ebpf.OpCall, Src: ebpf.CallKfunc, Imm: fn}
	}
	at := func(off int32) kpList { return kpList{ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, off)} }
	random := ebpf.CallImm(ebpf.HelperGetPrandomU32)
	task := kpList{ebpf.CallImm(ebpf.HelperGetCurrentTaskBTF), ebpf.Mov64Reg(cR7, cR0)}
	begin := func(off int32) kpList {
		return kpCat(at(off), kpList{ebpf.Mov64Reg(cR2, cR7), ebpf.Mov64Imm(cR3, 0), call(vmaNew)})
	}
	next := func(off int32) kpList { return kpCat(at(off), kpList{call(vmaNext)}) }
	end := func(off int32) kpList { return kpCat(at(off), kpList{call(vmaDestroy)}) }
	num := func(off int32, fn int32) kpList {
		return kpCat(at(off), kpList{ebpf.Mov64Imm(cR2, 0), ebpf.Mov64Imm(cR3, 4), call(fn)})
	}
	read := func(from ebpf.Register, by int32) kpList {
		return kpList{ebpf.Mov64Reg(cR3, from), ebpf.Add64Imm(cR3, by), ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -40), ebpf.Mov64Imm(cR2, 8), ebpf.CallImm(ebpf.HelperProbeRead)}
	}
	flat := func(parts ...kpList) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) { a.Emit(kpCat(parts...)...) }
	}
	// one runs body where next returned an area, which is in R8, and after
	// where the iterator has ended.
	one := func(body, after kpList) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			a.Emit(kpCat(task, begin(-8), next(-8), kpList{ebpf.Mov64Reg(cR8, cR0)})...)
			a.Jump(ebpf.JeqImm(cR8, 0, 0), "none")
			a.Emit(body...)
			a.Emit(end(-8)...)
			a.Emit(after...)
			a.Jump(ebpf.JA(0), "out")
			a.Label("none")
			a.Emit(end(-8)...)
		}
	}
	// loop runs body for each area, in R0.
	loop := func(before, body, after kpList) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			a.Emit(kpCat(task, before, begin(-8))...)
			a.Label("next")
			a.Emit(next(-8)...)
			a.Jump(ebpf.JeqImm(cR0, 0, 0), "done")
			a.Emit(body...)
			a.Jump(ebpf.JA(0), "next")
			a.Label("done")
			a.Emit(end(-8)...)
			a.Emit(after...)
		}
	}
	withTask := func(get kpList) func(a *ebpf.Assembler) { return flat(get, begin(-8), end(-8)) }
	addr := func(set kpList) func(a *ebpf.Assembler) {
		return flat(task, at(-8), kpList{ebpf.Mov64Reg(cR2, cR7)}, set, kpList{call(vmaNew)}, end(-8))
	}
	where := func(set kpList) func(a *ebpf.Assembler) {
		return flat(task, set, kpList{ebpf.Mov64Reg(cR2, cR7), ebpf.Mov64Imm(cR3, 0), call(vmaNew)}, end(-8))
	}
	bad := kpList{ebpf.Mov64Imm(cR3, 0), ebpf.LdxDW(cR3, cR3, 0)}

	cases := []struct {
		name string
		body func(a *ebpf.Assembler)

		// stricter says that the verifier may refuse what the kernel takes.
		stricter bool
	}{
		{name: "loop", body: loop(nil, nil, nil)},
		{name: "loop behind a check of the address", body: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Instruction{Op: ebpf.OpLdImm64, Dst: cR9, Src: ebpf.PseudoBTFID, Imm: vmaAddr})
			a.Jump(ebpf.JeqImm(cR9, 0, 0), "out")
			loop(nil, nil, nil)(a)
		}},
		{name: "loop closed by a check", body: func(a *ebpf.Assembler) {
			a.Emit(kpCat(task, begin(-8), next(-8), kpList{ebpf.Mov64Reg(cR7, cR0)})...)
			a.Jump(ebpf.JeqImm(cR7, 0, 0), "done")
			a.Label("again")
			a.Emit(read(cR7, int32(file))...)
			a.Emit(next(-8)...)
			a.Emit(ebpf.Mov64Reg(cR7, cR0))
			a.Jump(ebpf.JneImm(cR7, 0, 0), "again")
			a.Label("done")
			a.Emit(end(-8)...)
		}},
		{name: "loop that reads", body: loop(nil, read(cR0, int32(start)), nil)},
		{name: "loop that counts", body: loop(kpList{ebpf.Mov64Imm(cR8, 0)}, kpList{ebpf.Add64Imm(cR8, 1)}, nil)},
		{name: "loop that counts, count as an offset", body: loop(kpList{ebpf.Mov64Imm(cR8, 0)}, kpList{ebpf.Add64Imm(cR8, 1)}, kpList{ebpf.LdMapValue(cR1, 0, 0), ebpf.Add64Reg(cR1, cR8), ebpf.LdxB(cR0, cR1, 0)})},
		{name: "loop that counts on the stack, count as an offset", body: loop(kpList{ebpf.StDW(cR10, -16, 0)}, kpList{ebpf.LdxDW(cR8, cR10, -16), ebpf.Add64Imm(cR8, 1), ebpf.StxDW(cR10, cR8, -16)},
			kpList{ebpf.LdxDW(cR8, cR10, -16), ebpf.LdMapValue(cR1, 0, 0), ebpf.Add64Reg(cR1, cR8), ebpf.LdxB(cR0, cR1, 0)})},
		{name: "loop that moves a pointer", body: loop(kpList{ebpf.LdMapValue(cR8, 0, 0)}, kpList{ebpf.LdxB(cR1, cR8, 0), ebpf.Add64Imm(cR8, 1)}, nil)},
		{name: "loop that starts another iterator", body: loop(nil, begin(-16), nil)},
		{name: "loop with an iterator in it", body: loop(nil, kpCat(begin(-16), next(-16), end(-16)), nil)},
		{name: "loop with an endless loop in it", body: loop(nil, kpList{ebpf.JA(-1)}, nil)},
		{name: "loop that sleeps", body: loop(nil, kpList{ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -40), ebpf.Mov64Imm(cR2, 8), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperCopyFromUser)}, nil)},
		{name: "loop without next", body: func(a *ebpf.Assembler) {
			a.Emit(kpCat(task, begin(-8))...)
			a.Label("again")
			a.Emit(random)
			a.Jump(ebpf.JneImm(cR0, 7, 0), "again")
			a.Emit(end(-8)...)
		}},

		{name: "new and destroy", body: flat(task, begin(-8), end(-8))},
		{name: "new alone", body: flat(task, begin(-8))},
		{name: "new and next", body: flat(task, begin(-8), next(-8))},
		{name: "new twice", body: flat(task, begin(-8), begin(-8), end(-8))},
		{name: "two iterators", body: flat(task, begin(-8), begin(-16), end(-8), end(-16))},
		{name: "two iterators, one ends", body: flat(task, begin(-8), begin(-16), end(-8))},
		{name: "new again after destroy", body: flat(task, begin(-8), end(-8), begin(-8), end(-8))},
		{name: "destroy twice", body: flat(task, begin(-8), end(-8), end(-8))},
		{name: "destroy alone", body: flat(end(-8))},
		{name: "destroy of set stack", body: flat(kpList{ebpf.StDW(cR10, -8, 0)}, end(-8))},
		{name: "next alone", body: flat(next(-8))},
		{name: "next after destroy", body: flat(task, begin(-8), end(-8), next(-8))},
		{name: "next after the end", body: loop(nil, nil, next(-8))},
		{name: "next twice", body: flat(task, begin(-8), next(-8), next(-8), end(-8))},
		{name: "result of new returned", body: flat(task, begin(-8), kpList{ebpf.Mov64Reg(cR8, cR0)}, end(-8), kpList{ebpf.Mov64Reg(cR0, cR8), ebpf.And64Imm(cR0, 1), ebpf.Exit()})},
		{name: "result of destroy", body: flat(task, begin(-8), end(-8), kpList{ebpf.Mov64Reg(cR8, cR0)})},
		{name: "R1 after next", body: flat(task, begin(-8), next(-8), kpList{ebpf.Mov64Reg(cR8, cR1)}, end(-8))},
		{name: "exit in the loop", body: loop(nil, kpList{ebpf.Mov64Imm(cR0, 0), ebpf.Exit()}, nil)},

		{name: "numbers, next of areas", body: flat(num(-8, numNew), next(-8), num(-8, numDestroy))},
		{name: "numbers, destroy of areas", body: flat(num(-8, numNew), end(-8))},
		{name: "areas, next of numbers", body: flat(task, begin(-8), num(-8, numNext), end(-8))},
		{name: "areas, destroy of numbers", body: flat(task, begin(-8), num(-8, numDestroy))},
		{name: "areas after numbers in the same slot", body: flat(num(-8, numNew), num(-8, numDestroy), task, begin(-8), end(-8))},
		{name: "areas or numbers in the same slot", body: func(a *ebpf.Assembler) {
			a.Emit(kpCat(task, kpList{random})...)
			a.Jump(ebpf.JeqImm(cR0, 7, 0), "num")
			a.Emit(begin(-8)...)
			a.Jump(ebpf.JA(0), "join")
			a.Label("num")
			a.Emit(num(-8, numNew)...)
			a.Label("join")
			a.Emit(end(-8)...)
		}},

		{name: "iterator read", body: flat(task, begin(-8), kpList{ebpf.LdxDW(cR1, cR10, -8)}, end(-8))},
		{name: "iterator written", body: flat(task, begin(-8), kpList{ebpf.StDW(cR10, -8, 0)}, end(-8))},
		{name: "iterator partly written", body: flat(task, begin(-8), kpList{ebpf.StB(cR10, -4, 0)}, end(-8))},
		{name: "iterator read by a helper", body: flat(task, begin(-8), kpList{ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -8), ebpf.Mov64Imm(cR2, 8), ebpf.CallImm(ebpf.HelperTracePrintk)}, end(-8))},
		{name: "stack read after destroy", body: flat(task, begin(-8), end(-8), kpList{ebpf.LdxDW(cR1, cR10, -8)}), stricter: true},

		{name: "iterator at -12", body: flat(task, begin(-12), end(-12))},
		{name: "iterator at 0", body: flat(task, begin(0), end(0))},
		{name: "iterator at -512", body: flat(task, begin(-512), end(-512))},
		{name: "iterator at -520", body: flat(task, begin(-520), end(-520))},
		{name: "iterator in a map", body: where(kpList{ebpf.LdMapValue(cR1, 0, 0)})},
		{name: "iterator at 0 as a number", body: where(kpList{ebpf.Mov64Imm(cR1, 0)})},
		{name: "iterator at any of two slots", body: where(kpList{random, ebpf.And64Imm(cR0, 8), ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -16), ebpf.Add64Reg(cR1, cR0)})},
		{name: "iterator over the context", body: where(kpList{ebpf.Mov64Reg(cR1, cR6)})},
		{name: "iterator over set stack", body: flat(kpList{ebpf.StDW(cR10, -8, 1)}, task, begin(-8), end(-8))},

		{name: "task checked", body: withTask(kpCat(task, kpList{ebpf.JneImm(cR7, 0, 2), ebpf.Mov64Imm(cR0, 0), ebpf.Exit()}))},
		{name: "task from the stack", body: withTask(kpCat(task, kpList{ebpf.StxDW(cR10, cR7, -80), ebpf.LdxDW(cR7, cR10, -80)}))},
		{name: "task moved", body: withTask(kpCat(task, kpList{ebpf.Add64Imm(cR7, 8)}))},
		{name: "task moved forth and back", body: withTask(kpCat(task, kpList{ebpf.Add64Imm(cR7, 8), ebpf.Add64Imm(cR7, -8)}))},
		{name: "task moved by any of 0 and 8", body: withTask(kpCat(task, kpList{random, ebpf.And64Imm(cR0, 8), ebpf.Add64Reg(cR7, cR0)}))},
		{name: "leader of the task", body: withTask(kpCat(task, kpList{ebpf.LdxDW(cR7, cR7, leader)}))},
		{name: "leader of the task, checked", body: withTask(kpCat(task, kpList{ebpf.LdxDW(cR7, cR7, leader), ebpf.JneImm(cR7, 0, 2), ebpf.Mov64Imm(cR0, 0), ebpf.Exit()}))},
		{name: "task as a number", body: withTask(kpList{ebpf.CallImm(ebpf.HelperGetCurrentTask), ebpf.Mov64Reg(cR7, cR0)})},
		{name: "0 for the task", body: withTask(kpList{ebpf.Mov64Imm(cR7, 0)})},
		{name: "a random number for the task", body: withTask(kpList{random, ebpf.Mov64Reg(cR7, cR0)})},
		{name: "the task or 0", body: withTask(kpCat(task, kpList{random, ebpf.JeqImm(cR0, 7, 1), ebpf.Mov64Imm(cR7, 0)}))},
		{name: "stack for the task", body: withTask(kpList{ebpf.Mov64Reg(cR7, cR10), ebpf.Add64Imm(cR7, -80)})},
		{name: "the context for the task", body: withTask(kpList{ebpf.Mov64Reg(cR7, cR6)})},
		{name: "a map value for the task", body: withTask(kpList{ebpf.LdMapValue(cR7, 0, 0)})},
		{name: "a map for the task", body: withTask(kpList{ebpf.LdMapFD(cR7, 0)})},
		{name: "an area for the task", body: one(kpCat(at(-16), kpList{ebpf.Mov64Reg(cR2, cR8), ebpf.Mov64Imm(cR3, 0), call(vmaNew)}, end(-16)), nil)},

		{name: "an unknown address", body: flat(task, kpList{random, ebpf.Mov64Reg(cR3, cR0)}, at(-8), kpList{ebpf.Mov64Reg(cR2, cR7), call(vmaNew)}, end(-8))},
		{name: "address -1", body: addr(kpList{ebpf.Mov64Imm(cR3, -1)})},
		{name: "a pointer for the address", body: addr(kpList{ebpf.Mov64Reg(cR3, cR10)})},
		{name: "no address", body: addr(nil)},

		{name: "area loaded from", body: one(kpList{ebpf.LdxDW(cR1, cR8, start)}, nil)},
		{name: "area loaded from, not checked", body: flat(task, begin(-8), next(-8), kpList{ebpf.LdxDW(cR1, cR0, start)}, end(-8))},
		{name: "area given to a helper, not checked", body: flat(task, begin(-8), next(-8), read(cR0, 0), end(-8))},
		{name: "area moved and given to a helper, not checked", body: flat(task, begin(-8), next(-8), read(cR0, int32(file)), end(-8))},
		{name: "area moved and given to a helper", body: one(read(cR8, int32(file)), nil)},
		{name: "area moved in place, then loaded from", body: one(kpList{ebpf.Add64Imm(cR8, int32(start)), ebpf.LdxDW(cR1, cR8, 0)}, nil)},
		{name: "area moved by an unknown number", body: one(kpList{random, ebpf.Add64Reg(cR8, cR0)}, nil)},
		{name: "area read past its end", body: one(kpList{ebpf.LdxDW(cR1, cR8, 4096)}, nil)},
		{name: "area written to", body: one(kpList{ebpf.StDW(cR8, start, 0)}, nil)},
		{name: "mm of an area", body: one(kpList{ebpf.LdxDW(cR1, cR8, mm)}, nil)},
		{name: "mm of an area loaded from", body: one(kpList{ebpf.LdxDW(cR1, cR8, mm), ebpf.LdxDW(cR1, cR1, 0)}, nil)},
		{name: "area after next", body: one(kpCat(next(-8), kpList{ebpf.LdxDW(cR1, cR8, start)}), nil)},
		{name: "area after next, given to a helper", body: one(kpCat(next(-8), read(cR8, int32(start))), nil)},
		{name: "area after destroy", body: one(nil, kpList{ebpf.LdxDW(cR1, cR8, start)})},
		{name: "area after destroy, given to a helper", body: one(nil, read(cR8, int32(start)))},
		{name: "area after destroy, moved", body: one(nil, kpList{ebpf.Add64Imm(cR8, 8)})},
		{name: "area after destroy, multiplied", body: one(nil, kpList{ebpf.Mul64Imm(cR8, 2)})},
		{name: "area after destroy, checked again", body: one(nil, kpList{ebpf.JneImm(cR8, 0, 2), ebpf.Mov64Imm(cR3, 0), ebpf.LdxDW(cR3, cR3, 0)}), stricter: true},
		{name: "area on the stack after destroy", body: one(kpList{ebpf.StxDW(cR10, cR8, -16)}, kpList{ebpf.LdxDW(cR1, cR10, -16), ebpf.LdxDW(cR1, cR1, start)})},
		{name: "area in a map", body: one(kpList{ebpf.LdMapValue(cR1, 0, 0), ebpf.StxDW(cR1, cR8, 0)}, nil)},
		{name: "area printed", body: one(kpList{ebpf.Mov64Reg(cR1, cR8), ebpf.Mov64Imm(cR2, 8), ebpf.CallImm(ebpf.HelperTracePrintk)}, nil)},
		{name: "area returned", body: one(kpCat(end(-8), kpList{ebpf.Mov64Reg(cR0, cR8), ebpf.Exit()}), nil)},
		{name: "area compared with a random number", body: one(kpList{random, ebpf.JeqReg(cR8, cR0, 0)}, nil)},
		{name: "bad load where next returned 0", body: func(a *ebpf.Assembler) {
			a.Emit(kpCat(task, begin(-8), next(-8))...)
			a.Jump(ebpf.JneImm(cR0, 0, 0), "done")
			a.Emit(bad...)
			a.Label("done")
			a.Emit(end(-8)...)
		}},
		{name: "bad load where next returned an area", body: one(bad, nil)},
	}
	for _, h := range []kpHook{
		{"kprobe.s", progs.TypeKprobe, 0, "", verifier.FlagSleepable},
		{"kprobe", progs.TypeKprobe, 0, "", 0},
		{"tracepoint", progs.TypeTracepoint, 0, "", 0},
		{"raw_tp", progs.TypeRawTracepoint, 0, "", 0},
		{"perf_event", progs.TypePerfEvent, 0, "", 0},
		{"fentry", progs.TypeTracing, progs.AttachTraceFentry, "security_file_open", 0},
		{"lsm.s", progs.TypeLSM, progs.AttachLSMMAC, "file_open", verifier.FlagSleepable},
		{"sched_cls", progs.TypeSchedCLS, 0, "", 0},
		{"syscall", progs.TypeSyscall, 0, "", verifier.FlagSleepable},
	} {
		for i, c := range cases {
			var a ebpf.Assembler
			a.Emit(ebpf.Mov64Reg(cR6, cR1))
			c.body(&a)
			a.Label("out")
			a.Emit(ebpf.Mov64Imm(cR0, 0), ebpf.Exit())
			insns, err := a.Assemble()
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			probe := traceProbe{name: h.name + "; vma " + c.name, typ: h.typ, attach: h.attach, target: h.target, flags: h.flags,
				insns: insns, externs: externs, maps: specs, stricter: c.stricter}
			probe.check(t, k, rel, vmlinux)
			if i == 0 {
				probe.name, probe.proprietary = probe.name+", not GPL", true
				probe.check(t, k, rel, vmlinux)
			}
		}
	}
}

// TestOracleIteratorProgram loads iterator programs, SEC("iter/<target>").
func TestOracleIteratorProgram(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	if !k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 10}) {
		t.Skipf("needs Linux 5.10, this is %v", k)
	}
	vmlinux := kernelBTF(t)
	specs := []MapSpec{
		{Name: "a", Type: maps.TypeArray, KeySize: 4, ValueSize: 64, MaxEntries: 1},
		{Name: "h", Type: maps.TypeHash, KeySize: 4, ValueSize: 64, MaxEntries: 1},
		{Name: "rb", Type: maps.TypeRingBuf, MaxEntries: 4096},
	}
	seq, seqNum := structMember(t, vmlinux, "bpf_iter_meta", "seq"), structMember(t, vmlinux, "bpf_iter_meta", "seq_num")
	count := structMember(t, vmlinux, "seq_file", "count")
	ret := kpList{ebpf.Mov64Imm(cR0, 0), ebpf.Exit()}
	random := ebpf.CallImm(ebpf.HelperGetPrandomU32)
	bad := kpList{ebpf.Mov64Imm(cR3, 0), ebpf.LdxDW(cR3, cR3, 0)}

	// R7 gets the object, R8 the meta and R9 the seq_file.
	object, meta := ebpf.LdxDW(cR7, cR6, 8), ebpf.LdxDW(cR8, cR6, 0)
	checked := kpList{object, ebpf.JneImm(cR7, 0, 2), ebpf.Mov64Imm(cR0, 0), ebpf.Exit()}
	stack := kpList{ebpf.StDW(cR10, -8, 1), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -8)}
	size := func(n int32) kpList { return kpList{ebpf.Mov64Imm(cR3, n)} }
	file := kpList{meta, ebpf.LdxDW(cR9, cR8, seq)}
	write := func(get, data, n kpList) kpList {
		return kpCat(get, data, n, kpList{ebpf.Mov64Reg(cR1, cR9), ebpf.CallImm(ebpf.HelperSeqWrite)})
	}
	mem := kpList{ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -16), ebpf.Mov64Imm(cR2, 16)}
	from := func(id int32) kpList {
		return kpCat(checked, mem, kpList{ebpf.Mov64Reg(cR3, cR7), ebpf.CallImm(id)})
	}
	key := kpList{ebpf.StDW(cR10, -8, 0), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -8), ebpf.LdMapFD(cR1, 1)}

	for _, h := range []struct {
		target, object, num, ptr string
	}{
		{"bpf_prog", "bpf_prog", "len", "aux"},
		{"bpf_map", "bpf_map", "id", "ops"},
		{"bpf_link", "bpf_link", "id", "prog"},
		{"task", "task_struct", "pid", "group_leader"},
	} {
		if vmlinux.Func("bpf_iter_"+h.target) == nil {
			t.Logf("no iterator %s", h.target)
			continue
		}
		n, ptr := structMember(t, vmlinux, h.object, h.num), structMember(t, vmlinux, h.object, h.ptr)
		for _, c := range []struct {
			name string
			body kpList
		}{
			{"nothing", nil},
			{"writes a number of the object", kpCat(checked, kpList{ebpf.LdxW(cR1, cR7, n), ebpf.StxW(cR10, cR1, -4)}, write(file, kpList{ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -4)}, size(4)))},
			{"object", kpList{object}},
			{"object loaded from, not checked", kpList{object, ebpf.LdxW(cR1, cR7, n)}},
			{"object loaded from", kpCat(checked, kpList{ebpf.LdxW(cR1, cR7, n)})},
			{"object loaded from after a check of another load", kpCat(checked, kpList{object, ebpf.LdxW(cR1, cR7, n)})},
			{"object loaded from where it is 0", kpList{object, ebpf.JeqImm(cR7, 0, 1), ebpf.JA(1), ebpf.LdxW(cR1, cR7, n)}},
			{"object moved, not checked", kpList{object, ebpf.Add64Imm(cR7, 8)}},
			{"object moved", kpCat(checked, kpList{ebpf.Add64Imm(cR7, int32(n)), ebpf.LdxW(cR1, cR7, 0)})},
			{"object read past its end", kpCat(checked, kpList{ebpf.LdxDW(cR1, cR7, 32000)})},
			{"object written to", kpCat(checked, kpList{ebpf.StW(cR7, n, 0)})},
			{"object read by a helper, not checked", kpCat(kpList{object}, mem, kpList{ebpf.Mov64Reg(cR3, cR7), ebpf.CallImm(ebpf.HelperProbeReadKernel)})},
			{"bad load where the object is 0", kpCat(kpList{object, ebpf.JneImm(cR7, 0, 2)}, bad)},
			{"bad load where the object is not 0", kpCat(kpList{object, ebpf.JeqImm(cR7, 0, 2)}, bad)},
			{"member of the object loaded from, not checked", kpCat(checked, kpList{ebpf.LdxDW(cR7, cR7, ptr), ebpf.LdxB(cR1, cR7, 0)})},
			{"member of the object loaded from", kpCat(checked, kpList{ebpf.LdxDW(cR7, cR7, ptr), ebpf.JeqImm(cR7, 0, 1), ebpf.LdxB(cR1, cR7, 0)})},
			{"stricter: bad load where the member of the object is 0", kpCat(checked, kpList{ebpf.LdxDW(cR7, cR7, ptr), ebpf.JneImm(cR7, 0, 2)}, bad)},
			{"bad load where the member of the object is not 0", kpCat(checked, kpList{ebpf.LdxDW(cR7, cR7, ptr), ebpf.JeqImm(cR7, 0, 2)}, bad)},

			{"meta loaded from", kpList{meta, ebpf.LdxDW(cR1, cR8, seqNum)}},
			{"meta moved, then loaded from", kpList{meta, ebpf.Add64Imm(cR8, int32(seqNum)), ebpf.LdxDW(cR1, cR8, 0)}},
			{"meta read past its end", kpList{meta, ebpf.LdxDW(cR1, cR8, 24)}},
			{"meta written to", kpList{meta, ebpf.StDW(cR8, seqNum, 0)}},
			{"stricter: bad load where the meta is 0", kpCat(kpList{meta, ebpf.JneImm(cR8, 0, 2)}, bad)},
			{"stricter: bad load where the file is 0", kpCat(file, kpList{ebpf.JneImm(cR9, 0, 2)}, bad)},
			{"file loaded from", kpCat(file, kpList{ebpf.LdxDW(cR1, cR9, count)})},
			{"file written to", kpCat(file, kpList{ebpf.StDW(cR9, count, 0)})},

			{"write", write(file, stack, size(8))},
			{"write, file checked", write(kpCat(file, kpList{ebpf.JneImm(cR9, 0, 2)}, ret), stack, size(8))},
			{"write, file from the stack", write(kpCat(file, kpList{ebpf.StxDW(cR10, cR9, -80), ebpf.LdxDW(cR9, cR10, -80)}), stack, size(8))},
			{"write, file through a moved meta", write(kpList{meta, ebpf.Add64Imm(cR8, 8), ebpf.LdxDW(cR9, cR8, seq-8)}, stack, size(8))},
			{"write, file moved", write(kpCat(file, kpList{ebpf.Add64Imm(cR9, 8)}), stack, size(8))},
			{"write, file moved forth and back", write(kpCat(file, kpList{ebpf.Add64Imm(cR9, 8), ebpf.Add64Imm(cR9, -8)}), stack, size(8))},
			{"write, file or 0", write(kpCat(file, kpList{random, ebpf.JeqImm(cR0, 7, 1), ebpf.Mov64Imm(cR9, 0)}), stack, size(8))},
			{"write, file is 0", write(kpList{ebpf.Mov64Imm(cR9, 0)}, stack, size(8))},
			{"write, file is a random number", write(kpList{random, ebpf.Mov64Reg(cR9, cR0)}, stack, size(8))},
			{"write, file is the stack", write(kpList{ebpf.Mov64Reg(cR9, cR10)}, stack, size(8))},
			{"write, file is the context", write(kpList{ebpf.Mov64Reg(cR9, cR6)}, stack, size(8))},
			{"write, file is a map value", write(kpList{ebpf.LdMapValue(cR9, 0, 0)}, stack, size(8))},
			{"write, file is the meta", write(kpList{meta, ebpf.Mov64Reg(cR9, cR8)}, stack, size(8))},
			{"write, file is the object", write(kpCat(checked, kpList{ebpf.Mov64Reg(cR9, cR7)}), stack, size(8))},
			{"write of 0 bytes", write(file, stack, size(0))},
			{"write of 0 bytes at 0", write(file, kpList{ebpf.Mov64Imm(cR2, 0)}, size(0))},
			{"write of 8 bytes at 0", write(file, kpList{ebpf.Mov64Imm(cR2, 0)}, size(8))},
			{"write of -1 bytes", write(file, stack, size(-1))},
			{"write of 9 bytes of 8", write(file, stack, size(9))},
			{"write of an unknown size", write(kpCat(file, kpList{random, ebpf.Mov64Reg(cR3, cR0)}), stack, nil)},
			{"write of up to 8 bytes", write(kpCat(file, kpList{random, ebpf.Mov64Reg(cR3, cR0), ebpf.And64Imm(cR3, 7)}), stack, nil)},
			{"write of a map value", write(file, kpList{ebpf.LdMapValue(cR2, 0, 0)}, size(64))},
			{"write past a map value", write(file, kpList{ebpf.LdMapValue(cR2, 0, 0)}, size(65))},
			{"write of the object", write(kpCat(checked, file), kpList{ebpf.Mov64Reg(cR2, cR7)}, size(8))},
			{"write of a spilled pointer", write(kpCat(file, kpList{ebpf.StxDW(cR10, cR6, -8)}), kpList{ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -8)}, size(8))},
			{"result of a write returned", kpCat(write(file, stack, size(8)), kpList{ebpf.Exit()})},
			{"R1 after a write", kpCat(write(file, stack, size(8)), kpList{ebpf.Mov64Reg(cR7, cR1)})},
			{"file after a write", kpCat(write(file, stack, size(8)), write(nil, stack, size(8)))},

			{"returns 1", kpList{ebpf.Mov64Imm(cR0, 1), ebpf.Exit()}},
			{"returns 2", kpList{ebpf.Mov64Imm(cR0, 2), ebpf.Exit()}},
			{"returns -1", kpList{ebpf.Mov64Imm(cR0, -1), ebpf.Exit()}},
			{"returns 0 or 1", kpList{random, ebpf.And64Imm(cR0, 1), ebpf.Exit()}},
			{"returns 0 to 3", kpList{random, ebpf.And64Imm(cR0, 3), ebpf.Exit()}},
			{"returns anything", kpList{random, ebpf.Exit()}},
			{"returns the context", kpList{ebpf.Mov64Reg(cR0, cR6), ebpf.Exit()}},
			{"returns the meta", kpList{meta, ebpf.Mov64Reg(cR0, cR8), ebpf.Exit()}},
			{"returns nothing", kpList{ebpf.Exit()}},

			{"context at 16", kpList{ebpf.LdxDW(cR1, cR6, 16)}},
			{"context at -8", kpList{ebpf.LdxDW(cR1, cR6, -8)}},
			{"context at 4", kpList{ebpf.LdxW(cR1, cR6, 4)}},
			{"4 bytes of the meta pointer", kpList{ebpf.LdxW(cR1, cR6, 0)}},
			{"4 bytes of the object pointer", kpList{ebpf.LdxW(cR1, cR6, 8)}},
			{"context written to", kpList{ebpf.StDW(cR6, 8, 0)}},
			{"context moved", kpList{ebpf.Mov64Reg(cR1, cR6), ebpf.Add64Imm(cR1, 8), ebpf.LdxDW(cR1, cR1, 0)}},

			{"helper probe_read", from(ebpf.HelperProbeRead)},
			{"helper probe_read_str", from(ebpf.HelperProbeReadStr)},
			{"helper probe_read_kernel", from(ebpf.HelperProbeReadKernel)},
			{"helper probe_read_kernel_str", from(ebpf.HelperProbeReadKernelStr)},
			{"helper probe_read_user", from(ebpf.HelperProbeReadUser)},
			{"helper probe_read_user_str", from(ebpf.HelperProbeReadUserStr)},
			{"helper ktime_get_ns", kpList{ebpf.CallImm(ebpf.HelperKtimeGetNS)}},
			{"helper ktime_get_boot_ns", kpList{ebpf.CallImm(ebpf.HelperKtimeGetBootNS)}},
			{"helper jiffies64", kpList{ebpf.CallImm(ebpf.HelperJiffies64)}},
			{"helper get_prandom_u32", kpList{random}},
			{"helper get_current_pid_tgid", kpList{ebpf.CallImm(ebpf.HelperGetCurrentPidTgid)}},
			{"helper get_current_uid_gid", kpList{ebpf.CallImm(ebpf.HelperGetCurrentUIDGID)}},
			{"helper get_current_comm", kpCat(mem, kpList{ebpf.CallImm(ebpf.HelperGetCurrentComm)})},
			{"helper get_current_task", kpList{ebpf.CallImm(ebpf.HelperGetCurrentTask)}},
			{"helper get_smp_processor_id", kpList{ebpf.CallImm(ebpf.HelperGetSMPProcessorID)}},
			{"helper get_numa_node_id", kpList{ebpf.CallImm(42)}},
			{"helper trace_printk", kpCat(kpList{ebpf.StDW(cR10, -8, 0x41), ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -8), ebpf.Mov64Imm(cR2, 8), ebpf.CallImm(ebpf.HelperTracePrintk)})},
			{"helper map_lookup_elem", kpCat(key, kpList{ebpf.CallImm(ebpf.HelperMapLookupElem)})},
			{"helper map_update_elem", kpCat(key, kpList{ebpf.LdMapValue(cR3, 0, 0), ebpf.Mov64Imm(cR4, 0), ebpf.CallImm(ebpf.HelperMapUpdateElem)})},
			{"helper map_delete_elem", kpCat(key, kpList{ebpf.CallImm(ebpf.HelperMapDeleteElem)})},
			{"helper ringbuf_output", kpList{ebpf.StDW(cR10, -8, 0), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -8), ebpf.LdMapFD(cR1, 2), ebpf.Mov64Imm(cR3, 8), ebpf.Mov64Imm(cR4, 0), ebpf.CallImm(ebpf.HelperRingbufOutput)}},
		} {
			probe := traceProbe{name: "iter/" + h.target + "; " + c.name, typ: progs.TypeTracing, attach: progs.AttachTraceIter, target: h.target,
				insns: kpCat(kpList{ebpf.Mov64Reg(cR6, cR1)}, c.body, ret), maps: specs, stricter: strings.HasPrefix(c.name, "stricter")}
			probe.check(t, k, rel, vmlinux)
			if c.name == "nothing" || c.name == "write" {
				probe.name, probe.proprietary = probe.name+", not GPL", true
				probe.check(t, k, rel, vmlinux)
			}
		}
	}
	for _, h := range []kpHook{
		{"fentry", progs.TypeTracing, progs.AttachTraceFentry, "security_file_open", 0},
		{"lsm", progs.TypeLSM, progs.AttachLSMMAC, "file_open", 0},
		{"kprobe", progs.TypeKprobe, 0, "", 0},
	} {
		traceProbe{name: h.name + "; write, file is 0", typ: h.typ, attach: h.attach, target: h.target, maps: specs,
			insns: kpCat(write(kpList{ebpf.Mov64Imm(cR9, 0)}, stack, size(8)), ret)}.check(t, k, rel, vmlinux)
	}
}
