package ebpf

import (
	"bytes"
	"testing"

	"github.com/tehmaze/bpf/ebpf/ctx"
)

// traceRun is a helper call on a fresh machine with a given environment and
// context, and a writable guest buffer for the memory arguments.
type traceRun struct {
	t   *testing.T
	m   *machine
	set *HelperSet
	buf []byte
	ptr uint64
}

func newTraceRun(t *testing.T, env *ctx.Env, c ctx.Context, bufLen int, opts ...HelperOption) *traceRun {
	t.Helper()
	r := &traceRun{t: t, m: newMachine(), set: DefaultHelpers(opts...), buf: make([]byte, bufLen)}
	if env != nil {
		r.m.env = env
	}
	r.m.ctx, r.m.vm = c, &VM{}
	if bufLen > 0 {
		ptr, err := r.m.mapRegion(r.buf, true)
		if err != nil {
			t.Fatal(err)
		}
		r.ptr = ptr
	}
	return r
}

func (r *traceRun) call(id int32, args ...uint64) uint64 {
	r.t.Helper()
	fn := r.set.fns[id]
	if fn == nil {
		r.t.Fatalf("helper %d not registered", id)
	}
	c := &r.m.call
	c.reset()
	c.R1, c.R2, c.R3, c.R4, c.R5 = 0, 0, 0, 0, 0
	for i, a := range args {
		switch i {
		case 0:
			c.R1 = a
		case 1:
			c.R2 = a
		case 2:
			c.R3 = a
		case 3:
			c.R4 = a
		case 4:
			c.R5 = a
		}
	}
	v, err := fn(c)
	if err != nil {
		r.t.Fatalf("helper %d: %v", id, err)
	}
	return v
}

func TestTraceHelperIdentity(t *testing.T) {
	env := &ctx.Env{
		CPU:          3,
		AttachCookie: 0xc00c1e,
		Task: &ctx.Task{
			PID: 11, TGID: 10, UID: 1000, GID: 100, Comm: "bash",
			CgroupID: 77, Addr: 0xffff888000001000,
		},
	}
	r := newTraceRun(t, env, nil, 0)
	for _, tc := range []struct {
		name string
		id   int32
		want uint64
	}{
		{"get_current_pid_tgid", HelperGetCurrentPidTgid, 10<<32 | 11},
		{"get_current_uid_gid", HelperGetCurrentUIDGID, 100<<32 | 1000},
		{"get_current_cgroup_id", HelperGetCurrentCgroupID, 77},
		{"get_current_task", HelperGetCurrentTask, 0xffff888000001000},
		{"get_smp_processor_id", HelperGetSMPProcessorID, 3},
		{"get_attach_cookie", HelperGetAttachCookie, 0xc00c1e},
		{"get_func_ip without kprobe context", HelperGetFuncIP, 0},
	} {
		if got := r.call(tc.id); got != tc.want {
			t.Errorf("%s = %#x, want %#x", tc.name, got, tc.want)
		}
	}
}

func TestTraceHelperZeroEnvKeepsDefaults(t *testing.T) {
	r := newTraceRun(t, nil, nil, 16)
	for _, id := range []int32{
		HelperGetCurrentPidTgid, HelperGetCurrentUIDGID, HelperGetCurrentCgroupID,
		HelperGetCurrentTask, HelperGetSMPProcessorID, HelperGetAttachCookie,
	} {
		if got := r.call(id); got != 0 {
			t.Errorf("helper %d = %#x with the zero Env", id, got)
		}
	}
	r.buf[0] = 'x'
	if got := r.call(HelperGetCurrentComm, r.ptr, 16); got != 0 || !bytes.Equal(r.buf, make([]byte, 16)) {
		t.Errorf("comm = %d, %q; want empty", got, r.buf)
	}
}

func TestTraceHelperClocks(t *testing.T) {
	tick := uint64(0)
	r := newTraceRun(t, nil, nil, 0, WithClock(func() uint64 { tick += 4_000_000; return tick }))
	if got := r.call(HelperKtimeGetNS); got != 4_000_000 {
		t.Errorf("ktime_get_ns = %d from the set's clock", got)
	}
	if got := r.call(HelperKtimeGetBootNS); got != 8_000_000 {
		t.Errorf("ktime_get_boot_ns = %d", got)
	}
	if got := r.call(HelperJiffies64); got != 3 {
		t.Errorf("jiffies64 = %d at 12ms, want 3 at HZ=250", got)
	}

	env := &ctx.Env{Now: func() uint64 { return 1_000_000_000 }}
	r = newTraceRun(t, env, nil, 0)
	for _, id := range []int32{HelperKtimeGetNS, HelperKtimeGetBootNS} {
		if got := r.call(id); got != 1_000_000_000 {
			t.Errorf("helper %d = %d, want Env.Now", id, got)
		}
	}
	if got := r.call(HelperJiffies64); got != 250 {
		t.Errorf("jiffies64 = %d after 1s, want 250", got)
	}
}

func TestTraceHelperComm(t *testing.T) {
	for _, tc := range []struct {
		name string
		comm string
		size uint64
		ret  uint64
		want string
	}{
		{"padded", "bash", 8, 0, "bash\x00\x00\x00\x00"},
		{"truncated", "a-very-long-command-name", 8, 0, "a-very-\x00"},
		{"long buffer", "ls", 16, 0, "ls" + string(make([]byte, 14))},
		{"max comm", "123456789012345", 16, 0, "123456789012345\x00"},
		{"one byte", "ls", 1, 0, "\x00"},
		{"size zero", "ls", 0, negE(eINVAL), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newTraceRun(t, &ctx.Env{Task: &ctx.Task{Comm: tc.comm}}, nil, 16)
			for i := range r.buf {
				r.buf[i] = 0xff
			}
			if got := r.call(HelperGetCurrentComm, r.ptr, tc.size); got != tc.ret {
				t.Fatalf("ret = %#x, want %#x", got, tc.ret)
			}
			if got := string(r.buf[:len(tc.want)]); got != tc.want {
				t.Errorf("buf = %q, want %q", got, tc.want)
			}
			if tc.size < 16 && r.buf[tc.size] != 0xff {
				t.Error("wrote past size")
			}
		})
	}
}

func newMemories(t *testing.T) (kernel, user *ctx.Memory) {
	t.Helper()
	kernel, user = &ctx.Memory{}, &ctx.Memory{}
	for _, m := range []struct {
		mem  *ctx.Memory
		addr uint64
		b    string
	}{
		{kernel, 0xffff888000001000, "kernel\x00"},
		{kernel, 0xffff888000002000, "\x01\x02\x03\x04\x05\x06\x07\x08"},
		{user, 0x7f0000001000, "user\x00"},
		{user, 0x7f0000002000, "\x11\x22\x33\x44"},
	} {
		if err := m.mem.Map(m.addr, []byte(m.b)); err != nil {
			t.Fatal(err)
		}
	}
	return
}

func TestTraceProbeRead(t *testing.T) {
	kernel, user := newMemories(t)
	env := &ctx.Env{Kernel: kernel, User: user}
	const (
		k = 0xffff888000002000
		u = 0x7f0000002000
	)
	for _, tc := range []struct {
		name string
		id   int32
		addr uint64
		size uint64
		ret  uint64
		want string
	}{
		{"kernel from kernel", HelperProbeReadKernel, k, 4, 0, "\x01\x02\x03\x04"},
		{"kernel whole", HelperProbeReadKernel, k, 8, 0, "\x01\x02\x03\x04\x05\x06\x07\x08"},
		{"kernel past the end", HelperProbeReadKernel, k + 4, 8, negE(eFAULT), "\x00\x00\x00\x00\x00\x00\x00\x00"},
		{"kernel from user address", HelperProbeReadKernel, u, 4, negE(eRANGE), "\x00\x00\x00\x00"},
		{"user from user", HelperProbeReadUser, u, 4, 0, "\x11\x22\x33\x44"},
		{"user from kernel address", HelperProbeReadUser, k, 4, negE(eFAULT), "\x00\x00\x00\x00"},
		{"compat kernel", HelperProbeRead, k, 2, 0, "\x01\x02"},
		{"compat user", HelperProbeRead, u, 2, 0, "\x11\x22"},
		{"compat fault", HelperProbeRead, 0x1000, 2, negE(eFAULT), "\x00\x00"},
		{"copy_from_user", HelperCopyFromUser, u, 4, 0, "\x11\x22\x33\x44"},
		{"copy_from_user kernel address", HelperCopyFromUser, k, 4, negE(eFAULT), "\x00\x00\x00\x00"},
		{"size zero faulting address", HelperProbeReadKernel, 0, 0, 0, ""},
		{"NULL", HelperProbeReadKernel, 0, 4, negE(eRANGE), "\x00\x00\x00\x00"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newTraceRun(t, env, nil, 8)
			for i := range r.buf {
				r.buf[i] = 0xaa
			}
			if got := r.call(tc.id, r.ptr, tc.size, tc.addr); got != tc.ret {
				t.Fatalf("ret = %#x, want %#x", got, tc.ret)
			}
			if got := string(r.buf[:len(tc.want)]); got != tc.want {
				t.Errorf("dst = %x, want %x", got, tc.want)
			}
			if int(tc.size) < len(r.buf) && r.buf[tc.size] != 0xaa {
				t.Error("wrote past size")
			}
		})
	}
}

func TestTraceProbeReadWithoutMemory(t *testing.T) {
	r := newTraceRun(t, nil, nil, 4)
	for _, id := range []int32{HelperProbeRead, HelperProbeReadUser, HelperProbeReadKernel, HelperCopyFromUser} {
		r.buf[0] = 9
		if got := r.call(id, r.ptr, 4, 0xffff888000002000); got != negE(eFAULT) || r.buf[0] != 0 {
			t.Errorf("helper %d = %#x, buf %v", id, got, r.buf)
		}
	}
}

func TestTraceProbeReadStr(t *testing.T) {
	kernel, user := newMemories(t)
	env := &ctx.Env{Kernel: kernel, User: user}
	const (
		k = 0xffff888000001000
		u = 0x7f0000001000
	)
	for _, tc := range []struct {
		name string
		id   int32
		addr uint64
		size uint64
		ret  uint64
		want string
	}{
		{"kernel", HelperProbeReadKernelStr, k, 8, 7, "kernel\x00"},
		{"kernel exact", HelperProbeReadKernelStr, k, 7, 7, "kernel\x00"},
		{"kernel truncated", HelperProbeReadKernelStr, k, 4, 4, "ker\x00"},
		{"kernel size one", HelperProbeReadKernelStr, k, 1, 1, "\x00"},
		{"kernel size zero", HelperProbeReadKernelStr, k, 0, 0, ""},
		{"kernel size zero bad address", HelperProbeReadKernelStr, 0, 0, 0, ""},
		{"kernel from user address", HelperProbeReadKernelStr, u, 8, negE(eRANGE), "\x00\x00\x00\x00\x00\x00\x00\x00"},
		{"user", HelperProbeReadUserStr, u, 8, 5, "user\x00"},
		{"user from kernel address", HelperProbeReadUserStr, k, 8, negE(eFAULT), "\x00\x00\x00\x00\x00\x00\x00\x00"},
		{"compat kernel", HelperProbeReadStr, k, 8, 7, "kernel\x00"},
		{"compat user", HelperProbeReadStr, u, 8, 5, "user\x00"},
		{"compat fault", HelperProbeReadStr, 0x10, 8, negE(eFAULT), "\x00\x00\x00\x00\x00\x00\x00\x00"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newTraceRun(t, env, nil, 8)
			for i := range r.buf {
				r.buf[i] = 0xaa
			}
			if got := r.call(tc.id, r.ptr, tc.size, tc.addr); got != tc.ret {
				t.Fatalf("ret = %#x, want %#x", got, tc.ret)
			}
			if got := string(r.buf[:len(tc.want)]); got != tc.want {
				t.Errorf("dst = %q, want %q", got, tc.want)
			}
			if int(tc.size) < len(r.buf) && r.buf[tc.size] != 0xaa {
				t.Error("wrote past size")
			}
		})
	}
}

func TestTraceNSPidTgid(t *testing.T) {
	task := &ctx.Task{PID: 5, TGID: 4, NSDev: 4, NSIno: 4026531836}
	for _, tc := range []struct {
		name      string
		task      *ctx.Task
		dev, ino  uint64
		size      uint64
		ret       uint64
		pid, tgid uint32
	}{
		{"match uses PID and TGID", task, 4, 4026531836, 8, 0, 5, 4},
		{"explicit namespace ids", &ctx.Task{PID: 5, TGID: 4, NSPID: 1, NSTGID: 1, NSDev: 4, NSIno: 7}, 4, 7, 8, 0, 1, 1},
		{"other inode", task, 4, 1, 8, negE(eNOENT), 0, 0},
		{"other device", task, 5, 4026531836, 8, negE(eNOENT), 0, 0},
		{"wrong size", task, 4, 4026531836, 4, negE(eINVAL), 0, 0},
		{"dev too wide", task, 1 << 32, 4026531836, 8, negE(eINVAL), 0, 0},
		{"no task", nil, 0, 0, 8, negE(eINVAL), 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newTraceRun(t, &ctx.Env{Task: tc.task}, nil, 8)
			for i := range r.buf {
				r.buf[i] = 0xaa
			}
			if got := r.call(HelperGetNSCurrentPidTgid, tc.dev, tc.ino, r.ptr, tc.size); got != tc.ret {
				t.Fatalf("ret = %#x, want %#x", got, tc.ret)
			}
			if tc.size != 8 {
				return
			}
			pid := uint32(r.buf[0]) | uint32(r.buf[1])<<8 | uint32(r.buf[2])<<16 | uint32(r.buf[3])<<24
			tgid := uint32(r.buf[4]) | uint32(r.buf[5])<<8 | uint32(r.buf[6])<<16 | uint32(r.buf[7])<<24
			if pid != tc.pid || tgid != tc.tgid {
				t.Errorf("nsdata = {%d, %d}, want {%d, %d}", pid, tgid, tc.pid, tc.tgid)
			}
		})
	}
}

func TestTraceActions(t *testing.T) {
	var log ctx.ActionLog
	env := &ctx.Env{OnAction: log.Record}
	regs := ctx.NewRegs(ctx.ArchX86_64)
	regs.SetReturn(1)
	r := newTraceRun(t, env, regs, 0)

	if got := r.call(HelperSendSignal, 9); got != 0 {
		t.Errorf("send_signal(9) = %#x", got)
	}
	if got := r.call(HelperSendSignalThread, 15); got != 0 {
		t.Errorf("send_signal_thread(15) = %#x", got)
	}
	if got := r.call(HelperSendSignal, 65); got != negE(eINVAL) {
		t.Errorf("send_signal(65) = %#x, want -EINVAL", got)
	}
	if got := r.call(HelperSendSignal, 0); got != 0 {
		t.Errorf("send_signal(0) = %#x", got)
	}
	if got := r.call(HelperOverrideReturn, 0, negE(eINVAL)); got != 0 {
		t.Errorf("override_return = %#x", got)
	}
	want := []ctx.Action{
		{Kind: ctx.ActionSendSignal, Value: 9},
		{Kind: ctx.ActionSendSignalThread, Value: 15},
		{Kind: ctx.ActionSendSignal, Value: 0},
		{Kind: ctx.ActionOverrideReturn, Value: -22},
	}
	got := log.Actions()
	if len(got) != len(want) {
		t.Fatalf("actions = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("action %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	if regs.Return() != negE(eINVAL) {
		t.Errorf("return register = %#x after override_return", regs.Return())
	}
}

func TestTraceFuncIP(t *testing.T) {
	regs := ctx.NewRegs(ctx.ArchARM64)
	regs.SetIP(0xffff800010001000)
	r := newTraceRun(t, nil, regs, 0)
	if got := r.call(HelperGetFuncIP, 0); got != 0xffff800010001000 {
		t.Errorf("get_func_ip = %#x", got)
	}
}

func TestTraceHelperPrototypes(t *testing.T) {
	for _, id := range []int32{
		HelperProbeRead, HelperProbeReadStr, HelperProbeReadUser, HelperProbeReadKernel,
		HelperProbeReadUserStr, HelperProbeReadKernelStr, HelperCopyFromUser,
		HelperGetCurrentTask, HelperGetCurrentUIDGID, HelperGetCurrentComm,
		HelperGetCurrentCgroupID, HelperSendSignal, HelperSendSignalThread, HelperJiffies64,
		HelperGetNSCurrentPidTgid, HelperKtimeGetBootNS, HelperGetFuncIP, HelperGetAttachCookie,
		HelperOverrideReturn,
	} {
		p, ok := HelperPrototype(id)
		if !ok || p.ID != id || p.Name == "" {
			t.Errorf("helper %d: prototype %+v, %v", id, p, ok)
		}
		if !DefaultHelpers().Has(id) {
			t.Errorf("helper %d (%s) is not in the default set", id, p.Name)
		}
	}
}

// TestTraceHelpersInProgram runs a program that calls a few of the helpers
// through the interpreter, with the zero Env.
func TestTraceHelpersInProgram(t *testing.T) {
	vm, err := New(prog(
		callH(HelperGetCurrentPidTgid),
		movX(R6, R0),
		callH(HelperGetSMPProcessorID),
		alu64X(ALUAdd, R0, R6),
		exit(),
	))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := vm.Run(nil); err != nil || got != 0 {
		t.Fatalf("Run = %d, %v", got, err)
	}
}
