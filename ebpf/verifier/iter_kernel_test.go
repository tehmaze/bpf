package verifier

import (
	"errors"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestIteratorPrograms checks SEC("iter/<target>") programs, as
// TestOracleIteratorProgram in the harness shows them.
func TestIteratorPrograms(t *testing.T) {
	type list = []ebpf.Instruction
	const unjudged = "not implemented"
	ctx, exit := list{ebpf.Mov64Reg(r6, r1)}, list{ebpf.Mov64Imm(r0, 0), ebpf.Exit()}
	object := list{ebpf.LdxDW(r7, r6, 8)}
	checked := list{ebpf.LdxDW(r7, r6, 8), ebpf.JneImm(r7, 0, 2), exit[0], exit[1]}
	file := func(off int16) list { return list{ebpf.LdxDW(r8, r6, 0), ebpf.LdxDW(r9, r8, off)} }
	write := list{ebpf.StDW(r10, -8, 1), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -8), ebpf.Mov64Imm(r3, 8), ebpf.Mov64Reg(r1, r9), ebpf.CallImm(ebpf.HelperSeqWrite)}
	for _, c := range []struct {
		name  string
		insns list
		want  string

		// on is the release, 7.3 if it is empty; to the target, bpf_prog
		// if it is empty.
		on, to string
		flags  uint32
	}{
		{name: "nothing", insns: then0()},
		{name: "nothing on 5.10", insns: then0(), on: "5.10"},
		{name: "nothing on 5.9", insns: then0(), on: "5.9", want: unjudged},
		{name: "sleepable", insns: then0(), flags: FlagSleepable, want: unjudged},
		{name: "another target", insns: then0(), to: "bpf_map_elem", want: unjudged},
		{name: "id of the program", insns: then0(ctx, checked, list{ebpf.LdxDW(r7, r7, 56), ebpf.LdxW(r1, r7, 32)}, file(0), write)},
		{name: "id of the program on 5.10", insns: then0(ctx, checked, list{ebpf.LdxDW(r7, r7, 56), ebpf.LdxW(r1, r7, 32)}, file(0), write), on: "5.10"},
		{name: "object not checked", insns: then0(ctx, object, list{ebpf.LdxW(r1, r7, 4)}), want: "R7 invalid mem access"},
		{name: "object checked", insns: then0(ctx, checked, list{ebpf.LdxW(r1, r7, 4)})},
		{name: "bad load where the object is 0", insns: then0(ctx, object, list{ebpf.JneImm(r7, 0, 2), ebpf.Mov64Imm(r3, 0), ebpf.LdxDW(r3, r3, 0)}), want: "R3 invalid mem access"},
		{name: "write", insns: then0(ctx, file(0), write)},
		{name: "write to another file of the meta", insns: then0(ctx, file(8), write), want: unjudged},
		{name: "write to the object", insns: then0(ctx, checked, list{ebpf.Mov64Reg(r9, r7)}, write), want: unjudged},
		{name: "write to 0", insns: then0(list{ebpf.Mov64Imm(r9, 0)}, write), want: "R1 type="},
		{name: "helper that is not judged", insns: then0(list{ebpf.CallImm(ebpf.HelperGetCurrentTaskBTF)}), want: unjudged},
		{name: "moved context", insns: then0(list{ebpf.Add64Imm(r1, 8), ebpf.LdxDW(r1, r1, 0)}), want: unjudged},
		{name: "moved context on 6.18", insns: then0(list{ebpf.Add64Imm(r1, 8), ebpf.LdxDW(r1, r1, 0)}), on: "6.18", want: "dereference of modified ctx"},
		{name: "past the context", insns: then0(list{ebpf.LdxDW(r1, r1, 16)}), want: "doesn't have"},
		{name: "returns 1", insns: list{ebpf.Mov64Imm(r0, 1), ebpf.Exit()}},
		{name: "returns 2", insns: list{ebpf.Mov64Imm(r0, 2), ebpf.Exit()}, want: "R0"},
		{name: "returns -1", insns: list{ebpf.Mov64Imm(r0, -1), ebpf.Exit()}, want: "R0"},
	} {
		if c.on == "" {
			c.on = "7.3"
		}
		if c.to == "" {
			c.to = "bpf_prog"
		}
		t.Run(c.name, oneMap{kernel: c.on, typ: progs.TypeTracing, attach: progs.AttachTraceIter, to: c.to, flags: c.flags,
			m: MapSpec{Name: "a", Type: maps.TypeArray, KeySize: 4, ValueSize: 64, MaxEntries: 1}, insns: c.insns, want: c.want}.run)
	}
	t.Run("seq_write in fentry", oneMap{kernel: "7.3", typ: progs.TypeTracing, attach: progs.AttachTraceFentry, to: "vfs_fn",
		m: MapSpec{Name: "a", Type: maps.TypeArray, KeySize: 4, ValueSize: 64, MaxEntries: 1}, insns: then0(list{ebpf.LdxDW(r9, r1, 0)}, write), want: unjudged}.run)
}

// TestTaskVMAIterator checks the iterator over the memory areas of a task, as
// TestOracleTaskVMAIterator in the harness shows it.
func TestTaskVMAIterator(t *testing.T) {
	type list = []ebpf.Instruction
	const unjudged = "not implemented"
	externs := []ebpf.Extern{
		{Name: "bpf_iter_task_vma_new", Kind: ebpf.ExternKfunc}, {Name: "bpf_iter_task_vma_next", Kind: ebpf.ExternKfunc}, {Name: "bpf_iter_task_vma_destroy", Kind: ebpf.ExternKfunc},
		{Name: "bpf_iter_num_new", Kind: ebpf.ExternKfunc}, {Name: "bpf_iter_num_next", Kind: ebpf.ExternKfunc}, {Name: "bpf_iter_num_destroy", Kind: ebpf.ExternKfunc},
	}
	call := func(fn int32) list {
		return list{ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -8), ebpf.Mov64Reg(r2, r7), ebpf.Mov64Imm(r3, 0), {Op: ebpf.OpCall, Src: ebpf.CallKfunc, Imm: fn}}
	}
	task := list{ebpf.CallImm(ebpf.HelperGetCurrentTaskBTF), ebpf.Mov64Reg(r7, r0)}
	zero := list{ebpf.Mov64Imm(r7, 0)}
	start, next, end := call(0), list{ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -8), {Op: ebpf.OpCall, Src: ebpf.CallKfunc, Imm: 1}}, list{ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -8), {Op: ebpf.OpCall, Src: ebpf.CallKfunc, Imm: 2}}
	read := list{ebpf.Mov64Reg(r3, r0), ebpf.Add64Imm(r3, 8), ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -16), ebpf.Mov64Imm(r2, 8), ebpf.CallImm(ebpf.HelperProbeRead)}
	join := func(parts ...list) list { l := then0(parts...); return l[:len(l)-2] }
	loop := func(body list) list {
		n := int16(len(body)) //nolint:gosec // a short body
		return join(task, start, next, list{ebpf.JeqImm(r0, 0, n+1)}, body, list{ebpf.JA(-n - 5)}, end)
	}
	numStart, numNext, numEnd := call(3), call(4), call(5)
	for _, c := range []struct {
		name  string
		insns list
		want  string
		on    string
		typ   progs.Type
	}{
		{name: "loop", insns: loop(nil)},
		{name: "loop on 6.12", insns: loop(nil), on: "6.12"},
		{name: "loop on 6.6", insns: loop(nil), on: "6.6", want: unjudged},
		{name: "loop that reads", insns: loop(read)},
		{name: "loop in tc", insns: loop(nil), typ: progs.TypeSchedCLS, want: unjudged},
		{name: "not ended", insns: join(task, start), want: "reference"},
		{name: "ended twice", insns: join(task, start, end, end), want: "expected an initialized iter_task_vma"},
		{name: "started twice", insns: join(task, start, start, end), want: "expected uninitialized iter_task_vma"},
		{name: "next of numbers", insns: join(task, start, numNext, end), want: "expected an initialized iter_num"},
		{name: "end of numbers", insns: join(task, start, numEnd), want: "expected an initialized iter_num"},
		{name: "numbers, next of areas", insns: join(zero, numStart, next, numEnd), want: "expected an initialized iter_task_vma"},
		{name: "numbers, end of areas", insns: join(zero, numStart, end), want: "expected an initialized iter_task_vma"},
		{name: "0 for the task", insns: join(zero, start, end), want: "expected a pointer to struct task_struct"},
		{name: "task moved", insns: join(task, list{ebpf.Add64Imm(r7, 8)}, start, end), want: unjudged},
		{name: "area not checked", insns: join(task, start, next, list{ebpf.LdxDW(r1, r0, 0)}, end), want: "R0 invalid mem access"},
		{name: "area read after the end", insns: join(task, start, next, list{ebpf.Mov64Reg(r8, r0)}, end, list{ebpf.JeqImm(r8, 0, 1), ebpf.LdxDW(r1, r8, 0)}), want: unjudged},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.on == "" {
				c.on = "7.3"
			}
			if c.typ == 0 {
				c.typ = progs.TypeKprobe
			}
			_, err := Verify(&Program{Instructions: then0(c.insns), Type: c.typ, GPL: true, Externs: externs}, WithKernel(kernelOf(t, c.on)), WithKernelBTF(kernelBTF()))
			switch {
			case c.want == "" && err != nil:
				t.Errorf("want accepted, got %v", err)
			case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
				t.Errorf("got %v, want %q", err, c.want)
			case errors.Is(err, ErrNotImplemented) != (c.want == unjudged):
				t.Errorf("got %v, want %q", err, c.want)
			}
		})
	}
}
