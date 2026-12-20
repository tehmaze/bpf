package ebpf

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
)

const testTaskAddr = 0xffff888000001000

func runWith(t *testing.T, insns []Instruction, c ctx.Context, env *ctx.Env, m ...maps.Map) uint64 {
	t.Helper()
	vm, err := New(insns, WithMaps(m...))
	if err != nil {
		t.Fatal(err)
	}
	r, err := vm.RunContext(c, env)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestGetCurrentTaskBTF(t *testing.T) {
	insns := prog(callH(HelperGetCurrentTaskBTF), exit())
	for _, tc := range []struct {
		name string
		env  *ctx.Env
		want uint64
	}{
		{"task", &ctx.Env{Task: &ctx.Task{Addr: testTaskAddr}}, testTaskAddr},
		{"task without address", &ctx.Env{Task: &ctx.Task{PID: 1}}, 0},
		{"no task", &ctx.Env{}, 0},
	} {
		if got := runWith(t, insns, ctx.NewRawTracepoint(), tc.env); got != tc.want {
			t.Errorf("%s: %#x, want %#x", tc.name, got, tc.want)
		}
	}
}

// storageGet calls bpf_task_storage_get(map 0, task, init, flags), where
// task is the current task or NULL, init is the stack buffer holding val or
// NULL, and returns the first word of the value, or -1 for a NULL result.
func storageGet(nullTask bool, init int32, flags int32) []Instruction {
	task := callH(HelperGetCurrentTaskBTF)
	if nullTask {
		task = movK(R0, 0)
	}
	setInit := movK(R3, 0)
	if init != 0 {
		setInit = movX(R3, R10)
	}
	return prog(
		st(SizeW, R10, -4, init),
		task,
		movX(R2, R0),
		ldMap(R1, 0),
		setInit,
		alu64K(ALUAdd, R3, -4*boolInt(init != 0)),
		movK(R4, flags),
		callH(HelperTaskStorageGet),
		jmpK(JumpNE, R0, 0, 2),
		movK(R0, -1),
		exit(),
		ldx(SizeW, R0, R0, 0),
		exit(),
	)
}

func boolInt(b bool) int32 {
	if b {
		return 1
	}
	return 0
}

func TestTaskStorageGet(t *testing.T) {
	env := func() *ctx.Env { return &ctx.Env{Task: &ctx.Task{Addr: testTaskAddr}} }
	for _, tc := range []struct {
		name     string
		nullTask bool
		init     int32
		flags    int32
		pre      []byte // value of the task before the run
		want     uint64
	}{
		{"absent without create", false, 0, 0, nil, 0xffffffffffffffff},
		{"create with zero value", false, 0, 1, nil, 0},
		{"create with initial value", false, 9, 1, nil, 9},
		{"existing value is kept", false, 9, 1, []byte{5, 0, 0, 0}, 5},
		{"existing without create", false, 0, 0, []byte{5, 0, 0, 0}, 5},
		{"unknown flag", false, 0, 2, []byte{5, 0, 0, 0}, 0xffffffffffffffff},
		{"create and unknown flag", false, 0, 3, nil, 0xffffffffffffffff},
		{"NULL task", true, 0, 1, nil, 0xffffffffffffffff},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := maps.NewTaskStorage(4)
			if tc.pre != nil {
				if err := m.Set(testTaskAddr, tc.pre, maps.UpdateAny); err != nil {
					t.Fatal(err)
				}
			}
			got := runWith(t, storageGet(tc.nullTask, tc.init, tc.flags), ctx.NewRawTracepoint(), env(), m)
			if got != tc.want {
				t.Errorf("= %#x, want %#x", got, tc.want)
			}
		})
	}
}

func TestTaskStorageGetWritesThrough(t *testing.T) {
	m := maps.NewTaskStorage(4)
	insns := prog(
		callH(HelperGetCurrentTaskBTF),
		movX(R2, R0),
		ldMap(R1, 0),
		movK(R3, 0),
		movK(R4, 1),
		callH(HelperTaskStorageGet),
		jmpK(JumpEQ, R0, 0, 1),
		st(SizeW, R0, 0, 42),
		movK(R0, 0),
		exit(),
	)
	runWith(t, insns, ctx.NewRawTracepoint(), &ctx.Env{Task: &ctx.Task{Addr: testTaskAddr}}, m)
	if got := m.Get(testTaskAddr); len(got) != 4 || got[0] != 42 {
		t.Errorf("value after the run = %v, want 42 first", got)
	}
}

func TestTaskStorageDeleteHelper(t *testing.T) {
	m := maps.NewTaskStorage(4)
	if err := m.Set(testTaskAddr, []byte{1, 0, 0, 0}, maps.UpdateAny); err != nil {
		t.Fatal(err)
	}
	del := func(task bool) uint64 {
		insns := prog(
			callH(HelperGetCurrentTaskBTF),
			movX(R2, R0),
			ldMap(R1, 0),
			callH(HelperTaskStorageDelete),
			exit(),
		)
		env := &ctx.Env{}
		if task {
			env.Task = &ctx.Task{Addr: testTaskAddr}
		}
		return runWith(t, insns, ctx.NewRawTracepoint(), env, m)
	}
	for _, tc := range []struct {
		name string
		task bool
		want uint64
	}{
		{"first delete", true, 0},
		{"second delete", true, negE(eNOENT)},
		{"NULL task", false, negE(eINVAL)},
	} {
		if got := del(tc.task); got != tc.want {
			t.Errorf("%s = %#x, want %#x", tc.name, got, tc.want)
		}
	}
	if m.Get(testTaskAddr) != nil {
		t.Error("value survived the delete")
	}
}

func TestTaskStorageHelperRejectsOtherMaps(t *testing.T) {
	vm, err := New(storageGet(false, 0, 1), WithMaps(maps.NewArray(4, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vm.RunContext(ctx.NewRawTracepoint(), &ctx.Env{Task: &ctx.Task{Addr: 1}}); err == nil {
		t.Error("task_storage_get on an array map ran")
	}
}

func TestTaskHelperPrototypes(t *testing.T) {
	for _, id := range []int32{
		HelperGetCurrentTaskBTF, HelperTaskStorageGet, HelperTaskStorageDelete,
		HelperProbeWriteUser, HelperSeqWrite, HelperImaFileHash, HelperImaInodeHash,
		HelperGetFuncArg, HelperGetFuncRet, HelperGetFuncArgCnt,
	} {
		p, ok := HelperPrototype(id)
		if !ok || p.ID != id {
			t.Errorf("helper %d has no prototype", id)
		}
		if !DefaultHelpers().Has(id) {
			t.Errorf("helper %d (%s) is not in the default set", id, p.Name)
		}
	}
	if p, _ := HelperPrototype(HelperGetCurrentTaskBTF); p.Ret != RetPtrToBTFID {
		t.Errorf("get_current_task_btf returns %v", p.Ret)
	}
}
