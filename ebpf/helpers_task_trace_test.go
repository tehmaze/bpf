package ebpf

import (
	"encoding/binary"
	"testing"

	"github.com/tehmaze/bpf/ebpf/ctx"
)

const (
	ttCurrent = 0xffff888000001000
	ttOther   = 0xffff888000002000
	ttVMA     = 0xffff888000003000
	ttPath    = 0xffff888000004000
)

func ttRun(t *testing.T, env *ctx.Env, insns []Instruction) uint64 {
	t.Helper()
	vm, err := New(insns)
	if err != nil {
		t.Fatal(err)
	}
	r, err := vm.RunContext(ctx.NewRegs(ctx.ArchX86_64), env)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// ttFill stores 0xff in the 64 bytes at fp-64.
func ttFill() []any {
	var p []any
	for i := range 8 {
		p = append(p, st(SizeDW, R10, int16(-64+8*i), -1))
	}
	return p
}

func TestGetTaskStack(t *testing.T) {
	env := func() *ctx.Env {
		return &ctx.Env{
			Task:  &ctx.Task{Addr: ttCurrent},
			Tasks: []*ctx.Task{{Addr: ttOther, KernelStack: []uint64{0xa1, 0xa2, 0xa3}, UserStack: []uint64{0xb1, 0xb2}}},
			// The stacks of the current task come from the Env.
			KernelStack: []uint64{0xc1, 0xc2},
		}
	}
	const (
		skipOne = 1
		user    = int32(StackUser)
		buildID = int32(StackUserBuildID)
	)
	var errno = func(e int) uint64 { return negErrno(e) }
	for _, tc := range []struct {
		name  string
		task  uint64
		size  int32
		flags int32
		read  int16 // word to return instead of r0, -1 for r0
		want  uint64
	}{
		{"kernel stack of another task", ttOther, 64, 0, -1, 24},
		{"first frame", ttOther, 64, 0, 0, 0xa1},
		{"rest of the buffer zeroed", ttOther, 64, 0, 24, 0},
		{"skip", ttOther, 64, skipOne, 0, 0xa2},
		{"room limits the frames", ttOther, 16, 0, -1, 16},
		{"user stack", ttOther, 64, user, 8, 0xb2},
		{"current task falls back to the Env", ttCurrent, 64, 0, 0, 0xc1},
		{"current task without a user stack", ttCurrent, 64, user, -1, 0},
		{"skip beyond the stack", ttOther, 64, 4, -1, errno(eFAULT)},
		{"skip of all frames", ttOther, 64, 3, -1, 0},
		{"unknown task", 0xdead, 64, 0, -1, errno(eFAULT)},
		{"unknown flag", ttOther, 64, 1 << 12, -1, errno(eINVAL)},
		{"build id without user", ttOther, 64, buildID, -1, errno(eINVAL)},
		{"size not a multiple of 8", ttOther, 12, 0, -1, errno(eINVAL)},
		{"build id size", ttOther, 64, user | buildID, -1, 64},
		{"zero size", ttOther, 0, 0, -1, 0},
	} {
		p := ttFill()
		p = append(p, LdImm64(R1, tc.task), movX(R2, R10), alu64K(ALUAdd, R2, -64), movK(R3, tc.size), movK(R4, tc.flags), callH(HelperGetTaskStack))
		if tc.read >= 0 {
			p = append(p, ldx(SizeDW, R0, R10, -64+tc.read))
		}
		if got := ttRun(t, env(), prog(append(p, exit())...)); got != tc.want {
			t.Errorf("%s: %#x, want %#x", tc.name, got, tc.want)
		}
	}
}

func TestGetTaskStackBuildIDRecord(t *testing.T) {
	env := &ctx.Env{Tasks: []*ctx.Task{{Addr: ttOther, UserStack: []uint64{0xb1}}}}
	p := ttFill()
	p = append(p, LdImm64(R1, ttOther), movX(R2, R10), alu64K(ALUAdd, R2, -64), movK(R3, 32), movK(R4, int32(StackUser|StackUserBuildID)), callH(HelperGetTaskStack),
		ldx(SizeDW, R0, R10, -64+24), exit())
	if got := ttRun(t, env, prog(p...)); got != 0xb1 {
		t.Errorf("ip = %#x, want 0xb1", got)
	}
}

func TestDPath(t *testing.T) {
	env := func() *ctx.Env {
		e := &ctx.Env{}
		e.SetPath(ttPath, "/usr/bin/ls")
		return e
	}
	for _, tc := range []struct {
		name string
		addr uint64
		sz   int32
		read int16
		want uint64
	}{
		{"length with the NUL", ttPath, 64, -1, 12},
		{"exact fit", ttPath, 12, -1, 12},
		{"first bytes", ttPath, 64, 0, 0x7273752f}, // "/usr"
		{"NUL written", ttPath, 64, 8, 0x00736c2f}, // "/ls\0"
		{"one byte short", ttPath, 11, -1, negErrno(errnoNameTooLong)},
		{"zero size", ttPath, 0, -1, negErrno(errnoNameTooLong)},
		{"unregistered path", ttPath + 8, 64, -1, negErrno(eFAULT)},
	} {
		p := ttFill()
		p = append(p, LdImm64(R1, tc.addr), movX(R2, R10), alu64K(ALUAdd, R2, -64), movK(R3, tc.sz), callH(HelperDPath))
		if tc.read >= 0 {
			p = append(p, ldx(SizeW, R0, R10, -64+tc.read))
		}
		got := ttRun(t, env(), prog(append(p, exit())...))
		if got != tc.want {
			t.Errorf("%s: %#x, want %#x", tc.name, got, tc.want)
		}
	}
}

func TestDPathTooLongLeavesBuffer(t *testing.T) {
	env := &ctx.Env{}
	env.SetPath(ttPath, "/usr/bin/ls")
	p := ttFill()
	p = append(p, LdImm64(R1, ttPath), movX(R2, R10), alu64K(ALUAdd, R2, -64), movK(R3, 4), callH(HelperDPath),
		ldx(SizeW, R0, R10, -64), exit())
	if got := ttRun(t, env, prog(p...)); got != 0xffffffff {
		t.Errorf("buffer = %#x, want it untouched", got)
	}
}

// ttVMAEnv maps a vm_area_struct whose first fields are vm_start, vm_end,
// vm_flags and vm_pgoff, and gives the current task two mappings.
func ttVMAEnv(t *testing.T) *ctx.Env {
	t.Helper()
	var k ctx.Memory
	b := make([]byte, 32)
	for i, v := range []uint64{0x400000, 0x401000, 5, 3} {
		binary.LittleEndian.PutUint64(b[8*i:], v)
	}
	if err := k.Map(ttVMA, b); err != nil {
		t.Fatal(err)
	}
	return &ctx.Env{
		Kernel: &k,
		Task: &ctx.Task{Addr: ttCurrent, VMAs: []*ctx.VMA{
			{Start: 0x400000, End: 0x401000, Addr: ttVMA},
			{Start: 0x500000, End: 0x501000},
		}},
	}
}

// ttFindVMA calls bpf_find_vma(task, addr, cb, &ctx, flags). The callback
// stores its three arguments' first fields into the context at fp-32:
// vm_end of the vma, then the task pointer and the vma pointer, and
// returns 7, which the helper ignores. The program returns the helper result,
// or with read the context slot at fp-32+read.
func ttFindVMA(task, addr uint64, flags int32, read int16) []Instruction {
	var a Assembler
	a.Emit(st(SizeDW, R10, -32, -1), st(SizeDW, R10, -24, -1), st(SizeDW, R10, -16, -1),
		LdImm64(R1, task), LdImm64(R2, addr))
	a.LdFunc(R3, "cb")
	a.Emit(movX(R4, R10), alu64K(ALUAdd, R4, -32), movK(R5, flags), callH(HelperFindVMA))
	if read >= 0 {
		a.Emit(ldx(SizeDW, R0, R10, -32+read))
	}
	a.Emit(exit())
	a.Label("cb")
	a.Emit(ldx(SizeDW, R0, R2, 8), stx(SizeDW, R3, R0, 0), stx(SizeDW, R3, R1, 8), stx(SizeDW, R3, R2, 16), movK(R0, 7), exit())
	insns, err := a.Assemble()
	if err != nil {
		panic(err)
	}
	return insns
}

func TestFindVMA(t *testing.T) {
	for _, tc := range []struct {
		name  string
		task  uint64
		addr  uint64
		flags int32
		read  int16
		want  uint64
	}{
		{"result", ttCurrent, 0x400800, 0, -1, 0},
		{"vm_end seen by the callback", ttCurrent, 0x400800, 0, 0, 0x401000},
		{"task passed on", ttCurrent, 0x400800, 0, 8, ttCurrent},
		{"vma passed on", ttCurrent, 0x400800, 0, 16, ttVMA},
		{"first byte", ttCurrent, 0x400000, 0, -1, 0},
		{"end is outside", ttCurrent, 0x401000, 0, -1, negErrno(eNOENT)},
		{"no mapping", ttCurrent, 0x300000, 0, -1, negErrno(eNOENT)},
		{"mapping that was not laid out", ttCurrent, 0x500800, 0, -1, negErrno(eNOENT)},
		{"callback not run on a miss", ttCurrent, 0x300000, 0, 0, ^uint64(0)},
		{"unknown task", 0xdead, 0x400800, 0, -1, negErrno(eNOENT)},
		{"flags", ttCurrent, 0x400800, 1, -1, negErrno(eINVAL)},
	} {
		if got := ttRun(t, ttVMAEnv(t), ttFindVMA(tc.task, tc.addr, tc.flags, tc.read)); got != tc.want {
			t.Errorf("%s: %#x, want %#x", tc.name, got, tc.want)
		}
	}
}

func TestCopyFromUserTask(t *testing.T) {
	env := func() *ctx.Env {
		var other, cur ctx.Memory
		if err := other.Map(0x7000, []byte("hello, task")); err != nil {
			t.Fatal(err)
		}
		if err := cur.Map(0x9000, []byte("current!")); err != nil {
			t.Fatal(err)
		}
		return &ctx.Env{
			User: &cur,
			Task: &ctx.Task{Addr: ttCurrent},
			Tasks: []*ctx.Task{
				{Addr: ttOther, User: &other},
				{Addr: ttVMA},
			},
		}
	}
	for _, tc := range []struct {
		name  string
		task  uint64
		ptr   uint64
		size  int32
		flags int32
		read  int16
		want  uint64
	}{
		{"result", ttOther, 0x7000, 5, 0, -1, 0},
		{"data", ttOther, 0x7000, 5, 0, 0, 0x6f6c6c6568}, // "hello"
		{"offset", ttOther, 0x7007, 4, 0, 0, 0x6b736174}, // "task"
		{"current task uses Env.User", ttCurrent, 0x9000, 4, 0, 0, 0x72727563},
		{"task without memory", ttVMA, 0x7000, 4, 0, -1, negErrno(eFAULT)},
		{"task without memory zeroes", ttVMA, 0x7000, 4, 0, 0, 0},
		{"unknown task", 0xdead, 0x7000, 4, 0, -1, negErrno(eFAULT)},
		{"unmapped", ttOther, 0x6000, 4, 0, -1, negErrno(eFAULT)},
		{"partial read fails and zeroes", ttOther, 0x7008, 8, 0, 0, 0},
		{"partial read result", ttOther, 0x7008, 8, 0, -1, negErrno(eFAULT)},
		{"flags", ttOther, 0x7000, 4, 1, -1, negErrno(eINVAL)},
		{"flags leave dst alone", ttOther, 0x7000, 4, 1, 0, 0xffffffffffffffff},
		{"zero size", ttOther, 0x6000, 0, 0, -1, 0},
	} {
		p := ttFill()
		p = append(p, movX(R1, R10), alu64K(ALUAdd, R1, -64), movK(R2, tc.size), LdImm64(R3, tc.ptr), LdImm64(R4, tc.task), movK(R5, tc.flags), callH(HelperCopyFromUserTask))
		if tc.read >= 0 {
			p = append(p, ldx(SizeDW, R0, R10, -64+tc.read))
		}
		got := ttRun(t, env(), prog(append(p, exit())...))
		if tc.read >= 0 && tc.size < 8 && tc.flags == 0 && got != 0 {
			got &= 1<<(8*uint(tc.size)) - 1 // only the copied bytes
		}
		if got != tc.want {
			t.Errorf("%s: %#x, want %#x", tc.name, got, tc.want)
		}
	}
}
