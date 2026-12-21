//go:build linux

package loadcheck

import (
	"bufio"
	"encoding/binary"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/ctx"
)

// The helpers of this file's oracle need a tracing context. BPF_PROG_TEST_RUN
// runs fentry programs only on bpf_fentry_test* and the loader of this
// package cannot attach to a BTF id, so the programs here are of type
// syscall: sleepable, test-runnable, and allowed the tracing helpers
// (bpf_get_current_task_btf, get_task_stack, find_vma and
// copy_from_user_task). The task is always the current one, the test
// process. The programs return their answer, which the kernel truncates to
// 32 bits, so every comparison is on the low 32 bits. bpf_d_path is not
// allowed for this program type and is only probed.

// ttTaskAddr is the address of the current task in the interpreter's model.
const ttTaskAddr = 0xffff888000001000

// needTaskTrace skips unless the kernel can run a sleepable syscall program
// and has the helper.
func needTaskTrace(t *testing.T, since bpf.KernelVersion, helper string) {
	t.Helper()
	needDisposableMaps(t)
	k, _ := RunningKernel()
	if !k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 14}) || !k.AtLeast(since) {
		t.Skipf("%s needs Linux %d.%d and syscall programs 5.14, this is %v", helper, since.Major, since.Minor, k)
	}
	p, res, err := LoadProgram(ProgramSpec{Type: ProgSyscall, Flags: bpfFSleepable,
		Instructions: []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}})
	if err != nil || p == nil {
		t.Skipf("no sleepable syscall programs: %v %v", err, res.Errno)
	}
	_ = p.Close()
}

// ttLoad loads insns as a sleepable syscall program. A callback starts at
// slot cbSlot of the program, or there is none when it is 0.
func ttLoad(t *testing.T, insns []ebpf.Instruction, cbSlot uint32) *Program {
	t.Helper()
	spec := ProgramSpec{Type: ProgSyscall, Flags: bpfFSleepable, Instructions: insns}
	if cbSlot > 0 {
		blob, ids := btfFuncs("main", "callback")
		spec.BTF = blob
		spec.FuncInfo = []FuncInfo{{InsnOff: 0, TypeID: ids[0]}, {InsnOff: cbSlot, TypeID: ids[1]}}
	}
	p, res, err := LoadProgram(spec)
	if err != nil {
		t.Fatal(err)
	}
	if p == nil {
		t.Fatalf("the kernel rejects the program: %v\n%s", res.Errno, res.Log)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

// ttRunKernel runs p once. Syscall programs refuse a repeat count.
func ttRunKernel(t *testing.T, p *Program) uint32 {
	t.Helper()
	ret, err := p.TestRunWith(TestRunOptions{})
	if err != nil {
		t.Fatalf("BPF_PROG_TEST_RUN: %v", err)
	}
	return ret
}

// ttRunOurs runs insns on the interpreter.
func ttRunOurs(t *testing.T, insns []ebpf.Instruction, env *ctx.Env) uint32 {
	t.Helper()
	vm, err := ebpf.New(insns)
	if err != nil {
		t.Fatal(err)
	}
	r, err := vm.RunContext(ctx.NewRegs(ctx.ArchX86_64), env)
	if err != nil {
		t.Fatal(err)
	}
	return uint32(r)
}

// ttPick appends what a program returns: r7 (the helper's result) for a
// negative sel, else the word at fp+base+8*sel shifted right by shift.
func ttPick(a *ebpf.Assembler, sel int, base int16, shift int32) {
	if sel < 0 {
		a.Emit(ebpf.Mov64Reg(ebpf.R0, ebpf.R7), ebpf.Exit())
		return
	}
	a.Emit(ebpf.LdxDW(ebpf.R0, ebpf.R10, base+int16(8*sel)))
	if shift != 0 {
		a.Emit(ebpf.Rsh64Imm(ebpf.R0, shift))
	}
	a.Emit(ebpf.Exit())
}

// ttFill appends stores of 0xff over the words at fp+base.
func ttFill(a *ebpf.Assembler, base int16, words int) {
	for i := range words {
		a.Emit(ebpf.StDW(ebpf.R10, base+int16(8*i), -1))
	}
}

func ttAssemble(t *testing.T, a *ebpf.Assembler) []ebpf.Instruction {
	t.Helper()
	insns, err := a.Assemble()
	if err != nil {
		t.Fatal(err)
	}
	return insns
}

// ttStackProg calls bpf_get_task_stack(current, fp-128, size, flags) on a
// buffer of 0xff and returns the result for sel -1, else the low half of word
// sel (sel below 1000) or the high half of word sel-1000.
func ttStackProg(t *testing.T, size, flags int32, sel int) []ebpf.Instruction {
	var a ebpf.Assembler
	ttFill(&a, -128, 16)
	a.Emit(ebpf.CallImm(ebpf.HelperGetCurrentTaskBTF), ebpf.Mov64Reg(ebpf.R1, ebpf.R0),
		ebpf.Mov64Reg(ebpf.R2, ebpf.R10), ebpf.Add64Imm(ebpf.R2, -128),
		ebpf.Mov64Imm(ebpf.R3, size), ebpf.Mov64Imm(ebpf.R4, flags),
		ebpf.CallImm(ebpf.HelperGetTaskStack), ebpf.Mov64Reg(ebpf.R7, ebpf.R0))
	if sel >= 1000 {
		ttPick(&a, sel-1000, -128, 32)
	} else {
		ttPick(&a, sel, -128, 0)
	}
	return ttAssemble(t, &a)
}

// TestOracleGetTaskStack compares bpf_get_task_stack of the current task
// with the interpreter over sizes and flags. The kernel decides the stack,
// so each success is followed by reading the words the kernel stored; the
// interpreter then gets them as the task's stack, and must return the same
// byte count and leave the same buffer, the rest of it zeroed. Build id
// records are not compared: the kernel resolves them, the interpreter only
// has instruction pointers.
func TestOracleGetTaskStack(t *testing.T) {
	needTaskTrace(t, bpf.KernelVersion{Major: 5, Minor: 9}, "bpf_get_task_stack")
	const (
		user    = int32(ebpf.StackUser)
		buildID = int32(ebpf.StackUserBuildID)
	)
	for _, tc := range []struct {
		name        string
		size, flags int32
	}{
		{"kernel stack", 64, 0},
		{"kernel stack, small buffer", 16, 0},
		{"kernel stack, whole buffer", 128, 0},
		{"skip one", 64, 1},
		{"skip all", 64, 255},
		{"zero size", 0, 0},
		{"user stack", 64, user},
		{"user stack, skip one", 64, user | 1},
		{"size not a multiple of 8", 12, 0},
		{"unknown flag", 64, 1 << 12},
		{"build id without user", 64, buildID},
		{"build id, size not a multiple of 32", 40, user | buildID},
		{"build id", 128, user | buildID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kret := ttRunKernel(t, ttLoad(t, ttStackProg(t, tc.size, tc.flags, -1), 0))
			task := &ctx.Task{Addr: ttTaskAddr}
			stack := &task.KernelStack
			if tc.flags&user != 0 {
				stack = &task.UserStack
			}
			words := 0
			if r := int32(kret); r > 0 {
				words = int(r) / 8
				if tc.flags&buildID != 0 {
					words = int(r) / 32
				}
			}
			elem := 1
			if tc.flags&buildID != 0 {
				elem = 4
			}
			var kbuf []uint32
			for w := 0; w < min(words*elem, 16)*2; w++ {
				sel := w/2 + 1000*(w%2)
				kbuf = append(kbuf, ttRunKernel(t, ttLoad(t, ttStackProg(t, tc.size, tc.flags, sel), 0)))
			}
			// The stack the kernel saw is the words it stored after the skip
			// plus the skipped ones, which the interpreter gets as dummies.
			skip := int(tc.flags & 0xff)
			for range skip {
				*stack = append(*stack, 0xdead)
			}
			for w := 0; w < words; w++ {
				if tc.flags&buildID != 0 {
					*stack = append(*stack, 0xb1)
					continue
				}
				*stack = append(*stack, uint64(kbuf[2*w+1])<<32|uint64(kbuf[2*w]))
			}
			env := &ctx.Env{Task: task}
			if ours := ttRunOurs(t, ttStackProg(t, tc.size, tc.flags, -1), env); ours != kret {
				t.Errorf("kernel %d, interpreter %d", int32(kret), int32(ours))
			}
			if tc.flags&buildID != 0 || int32(kret) < 0 {
				return
			}
			for w := 0; w < min(words*elem, 16); w++ {
				for half := 0; half < 2; half++ {
					sel := w + 1000*half
					want := kbuf[2*w+half]
					if got := ttRunOurs(t, ttStackProg(t, tc.size, tc.flags, sel), env); got != want {
						t.Errorf("word %d half %d: kernel %#x, interpreter %#x", w, half, want, got)
					}
				}
			}
			// The word after the last frame: the kernel clears the rest of
			// the buffer on success, or leaves our 0xff.
			if int(tc.size)/8 > words {
				tail := ttRunKernel(t, ttLoad(t, ttStackProg(t, tc.size, tc.flags, words), 0))
				if got := ttRunOurs(t, ttStackProg(t, tc.size, tc.flags, words), env); got != tail {
					t.Errorf("first word after the stack: kernel %#x, interpreter %#x", tail, got)
				}
			}
		})
	}
}

// ttMapping returns an anonymous read-write mapping of two pages whose first
// page holds a pattern and whose second page is unmapped again, so that a
// read across the middle is a partial read. The mapping is released at the
// end of the test.
func ttMapping(t *testing.T) (addr uint64, pattern []byte) {
	t.Helper()
	// Three pages, of which only the middle one stays: the holes on both
	// sides keep the kernel from merging it with a neighbouring mapping
	// while the test runs.
	b, err := unix.Mmap(-1, 0, 3*4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil {
		t.Fatal(err)
	}
	base := uintptr(unsafe.Pointer(&b[0]))
	addr = uint64(base) + 4096
	for i := range 4096 {
		b[4096+i] = byte(i*7 + 3)
	}
	pattern = append([]byte(nil), b[4096:8192]...)
	for _, hole := range []uintptr{base, base + 8192} {
		if _, _, e := unix.Syscall(unix.SYS_MUNMAP, hole, 4096, 0); e != 0 {
			t.Fatal(e)
		}
	}
	// Read-only, so that a read-write mapping the Go runtime later places
	// in a hole cannot merge with it (observed on 6.1).
	if _, _, e := unix.Syscall(unix.SYS_MPROTECT, uintptr(addr), 4096, unix.PROT_READ); e != 0 {
		t.Fatal(e)
	}
	t.Cleanup(func() { _, _, _ = unix.Syscall(unix.SYS_MUNMAP, uintptr(addr), 4096, 0) })
	return addr, pattern
}

// ttCopyProg calls bpf_copy_from_user_task(fp-128, size, addr, current,
// flags) on a buffer of 0xff and returns the result for sel -1, else the
// low half of word sel.
func ttCopyProg(t *testing.T, addr uint64, size, flags int32, sel int) []ebpf.Instruction {
	var a ebpf.Assembler
	ttFill(&a, -128, 16)
	a.Emit(ebpf.CallImm(ebpf.HelperGetCurrentTaskBTF), ebpf.Mov64Reg(ebpf.R6, ebpf.R0),
		ebpf.Mov64Reg(ebpf.R1, ebpf.R10), ebpf.Add64Imm(ebpf.R1, -128),
		ebpf.Mov64Imm(ebpf.R2, size), ebpf.LdImm64(ebpf.R3, addr),
		ebpf.Mov64Reg(ebpf.R4, ebpf.R6), ebpf.Mov64Imm(ebpf.R5, flags),
		ebpf.CallImm(ebpf.HelperCopyFromUserTask), ebpf.Mov64Reg(ebpf.R7, ebpf.R0))
	ttPick(&a, sel, -128, 0)
	return ttAssemble(t, &a)
}

// TestOracleCopyFromUserTask compares bpf_copy_from_user_task of the
// current task, reading the memory of the test process, with the
// interpreter: the result and the first words of the buffer for a copy, a
// copy of an odd size, a partial read across the end of a mapping, an
// unmapped address, a zero size and non-zero flags. The kernel zeroes the
// destination on a fault, and the interpreter must too.
func TestOracleCopyFromUserTask(t *testing.T) {
	needTaskTrace(t, bpf.KernelVersion{Major: 5, Minor: 18}, "bpf_copy_from_user_task")
	addr, pattern := ttMapping(t)
	for _, tc := range []struct {
		name        string
		addr        uint64
		size, flags int32
		mapped      bool // the interpreter's memory has the first page
	}{
		{"copy", addr, 16, 0, true},
		{"odd size", addr + 3, 13, 0, true},
		{"last bytes of the mapping", addr + 4096 - 8, 8, 0, true},
		{"partial read", addr + 4096 - 8, 16, 0, true},
		{"unmapped", addr + 4096, 8, 0, true},
		{"null", 0, 8, 0, true},
		{"zero size", addr + 4096, 0, 0, true},
		{"flags", addr, 16, 1, true},
		{"flags, unmapped", addr + 4096, 8, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mem ctx.Memory
			if err := mem.Map(addr, append([]byte(nil), pattern...)); err != nil {
				t.Fatal(err)
			}
			env := &ctx.Env{Task: &ctx.Task{Addr: ttTaskAddr, User: &mem}}
			for sel := -1; sel < 4; sel++ {
				k := ttRunKernel(t, ttLoad(t, ttCopyProg(t, tc.addr, tc.size, tc.flags, sel), 0))
				if o := ttRunOurs(t, ttCopyProg(t, tc.addr, tc.size, tc.flags, sel), env); o != k {
					t.Errorf("sel %d: kernel %#x, interpreter %#x", sel, k, o)
				}
			}
		})
	}
}

// ttSelf is a mapping of /proc/self/maps.
type ttSelf struct {
	start, end, pgoff, flags uint64
	file                     string
}

// ttMaps reads /proc/self/maps.
func ttMaps(t *testing.T) []ttSelf {
	t.Helper()
	f, err := os.Open("/proc/self/maps")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var out []ttSelf
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 5 {
			continue
		}
		lo, hi, _ := strings.Cut(fs[0], "-")
		var m ttSelf
		m.start, _ = strconv.ParseUint(lo, 16, 64)
		m.end, _ = strconv.ParseUint(hi, 16, 64)
		off, _ := strconv.ParseUint(fs[2], 16, 64)
		m.pgoff = off / 4096
		if len(fs) < 6 {
			// An anonymous mapping: /proc shows offset 0, but the kernel
			// keeps the page number of its start in vm_pgoff.
			m.pgoff = m.start / 4096
		}
		for i, c := range "rwxs" {
			if fs[1][i] == byte(c) {
				m.flags |= 1 << i
			}
		}
		if len(fs) > 5 {
			m.file = fs[5]
		}
		out = append(out, m)
	}
	return out
}

// ttVMAProg calls bpf_find_vma(current, addr, callback, fp-40, flags). The
// callback stores vm_start, vm_end, vm_flags, vm_pgoff and its task argument
// into the context. The program returns the result for sel -1, else the word
// sel of the context: the starts and ends in pages, the flags with the low
// four bits (read, write, exec, shared), the offset, and for word 4 whether
// the callback saw the current task. The second result is the slot of the
// callback.
func ttVMAProg(t *testing.T, offs [4]int16, addr uint64, flags int32, sel int) ([]ebpf.Instruction, uint32) {
	var a ebpf.Assembler
	for i := range 5 {
		a.Emit(ebpf.StDW(ebpf.R10, int16(-40+8*i), 0))
	}
	a.Emit(ebpf.CallImm(ebpf.HelperGetCurrentTaskBTF), ebpf.Mov64Reg(ebpf.R6, ebpf.R0),
		ebpf.Mov64Reg(ebpf.R1, ebpf.R6), ebpf.LdImm64(ebpf.R2, addr))
	a.LdFunc(ebpf.R3, "callback")
	a.Emit(ebpf.Mov64Reg(ebpf.R4, ebpf.R10), ebpf.Add64Imm(ebpf.R4, -40), ebpf.Mov64Imm(ebpf.R5, flags),
		ebpf.CallImm(ebpf.HelperFindVMA), ebpf.Mov64Reg(ebpf.R7, ebpf.R0))
	switch sel {
	case 0, 1:
		ttPick(&a, sel, -40, 12)
	case 2:
		a.Emit(ebpf.LdxDW(ebpf.R0, ebpf.R10, -24), ebpf.And64Imm(ebpf.R0, 0xf), ebpf.Exit())
	case 3:
		ttPick(&a, 3, -40, 0)
	case 4:
		a.Emit(ebpf.LdxDW(ebpf.R0, ebpf.R10, -8), ebpf.JeqReg(ebpf.R0, ebpf.R6, 2),
			ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit(), ebpf.Mov64Imm(ebpf.R0, 1), ebpf.Exit())
	default:
		ttPick(&a, -1, 0, 0)
	}
	cb := []ebpf.Instruction{
		ebpf.LdxDW(ebpf.R4, ebpf.R2, offs[0]), ebpf.StxDW(ebpf.R3, ebpf.R4, 0),
		ebpf.LdxDW(ebpf.R4, ebpf.R2, offs[1]), ebpf.StxDW(ebpf.R3, ebpf.R4, 8),
		ebpf.LdxDW(ebpf.R4, ebpf.R2, offs[2]), ebpf.StxDW(ebpf.R3, ebpf.R4, 16),
		ebpf.LdxDW(ebpf.R4, ebpf.R2, offs[3]), ebpf.StxDW(ebpf.R3, ebpf.R4, 24),
		ebpf.StxDW(ebpf.R3, ebpf.R1, 32),
		ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit(),
	}
	a.Label("callback")
	a.Emit(cb...)
	insns := ttAssemble(t, &a)
	slots := func(in []ebpf.Instruction) uint32 {
		code, err := ebpf.Encode(in, binary.NativeEndian)
		if err != nil {
			t.Fatal(err)
		}
		return uint32(len(code) / ebpf.SlotSize)
	}
	return insns, slots(insns) - slots(cb)
}

// TestOracleFindVMA compares bpf_find_vma of the current task with the
// interpreter, with the memory map of the test process, read from
// /proc/self/maps, as the task's mappings. The callback reads vm_start,
// vm_end, vm_flags and vm_pgoff of the struct vm_area_struct, at the offsets
// of the running kernel's BTF, and the program returns them in turn. Only
// the low four bits of vm_flags (VM_READ, VM_WRITE, VM_EXEC, VM_SHARED) are
// compared: the kernel sets more.
func TestOracleFindVMA(t *testing.T) {
	needTaskTrace(t, bpf.KernelVersion{Major: 5, Minor: 17}, "bpf_find_vma")
	spec, err := btf.LoadKernel()
	if err != nil {
		t.Skipf("no kernel BTF: %v", err)
	}
	k := ctx.NewKernel(spec)
	probe, err := k.Alloc("vm_area_struct")
	if err != nil {
		t.Skipf("no struct vm_area_struct: %v", err)
	}
	var offs [4]int16
	for i, m := range []string{"vm_start", "vm_end", "vm_flags", "vm_pgoff"} {
		off, err := probe.Offset(m)
		if err != nil {
			t.Fatalf("%s: %v", m, err)
		}
		offs[i] = int16(off)
	}
	addr, _ := ttMapping(t)
	text := uint64(reflect.ValueOf(TestOracleFindVMA).Pointer())
	for _, tc := range []struct {
		name  string
		addr  uint64
		flags int32
	}{
		{"anonymous mapping", addr + 100, 0},
		{"first byte of a mapping", addr, 0},
		{"last byte of a mapping", addr + 4095, 0},
		{"unmapped page", addr + 4096, 0},
		{"null", 0, 0},
		{"text of the test", text, 0},
		{"flags", addr, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A fresh model of the memory map for each case.
			k := ctx.NewKernel(spec)
			task := &ctx.Task{PID: uint32(os.Getpid()), TGID: uint32(os.Getpid()), Comm: "loadcheck"}
			if _, err := k.Task(task); err != nil {
				t.Fatal(err)
			}
			for _, m := range ttMaps(t) {
				v := &ctx.VMA{Start: m.start, End: m.end, Flags: m.flags, Pgoff: m.pgoff, File: m.file}
				if err := k.AddVMA(task, v); err != nil {
					t.Fatal(err)
				}
			}
			env := &ctx.Env{Task: task, Kernel: k.Memory()}
			for sel := -1; sel <= 4; sel++ {
				insns, cb := ttVMAProg(t, offs, tc.addr, tc.flags, sel)
				kret := ttRunKernel(t, ttLoad(t, insns, cb))
				ours := ttRunOurs(t, insns, env)
				if sel == 3 && tc.addr != text && ours != kret {
					// vm_pgoff of an anonymous mapping is the page number of
					// its start only until the kernel merges it with a
					// neighbour, which user space cannot see (observed once
					// on 7.0). Only file mappings are compared.
					t.Logf("anonymous vm_pgoff: kernel %#x, interpreter %#x", kret, ours)
					continue
				}
				if ours != kret {
					t.Errorf("sel %d: kernel %#x, interpreter %#x", sel, kret, ours)
				}
			}
		})
	}
}

// TestOracleDPath loads a syscall program that calls bpf_d_path. The kernel
// allows the helper in LSM programs and in a short list of functions, none of
// which a test run reaches, so this only records the verdict the kernel
// gives for the type, for the log of the sweep.
func TestOracleDPath(t *testing.T) {
	needTaskTrace(t, bpf.KernelVersion{Major: 5, Minor: 10}, "bpf_d_path")
	p, res, err := LoadProgram(ProgramSpec{Type: ProgSyscall, Flags: bpfFSleepable, Instructions: []ebpf.Instruction{
		ebpf.CallImm(ebpf.HelperGetCurrentTaskBTF), ebpf.Mov64Reg(ebpf.R1, ebpf.R0),
		ebpf.Mov64Reg(ebpf.R2, ebpf.R10), ebpf.Add64Imm(ebpf.R2, -64), ebpf.Mov64Imm(ebpf.R3, 64),
		ebpf.CallImm(ebpf.HelperDPath), ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit(),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if p != nil {
		_ = p.Close()
		t.Logf("kernel %v accepts bpf_d_path in a syscall program", res.Kernel)
		return
	}
	t.Logf("kernel %v rejects bpf_d_path in a syscall program: %v: %s", res.Kernel, res.Errno, lastLogLine(res.Log))
}
