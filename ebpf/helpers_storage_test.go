package ebpf

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// localCounter calls bpf_get_local_storage(map 0, 0), adds 1 to the first
// u64 of the value and returns the sum.
func localCounter() []Instruction {
	return prog(
		ldMap(R1, 0),
		movK(R2, 0),
		callH(HelperGetLocalStorage),
		movK(R1, 1),
		atomicOp(SizeDW, AtomicAdd|AtomicFetch, R0, R1, 0),
		alu64K(ALUAdd, R1, 1),
		movX(R0, R1),
		exit(),
	)
}

func TestGetLocalStorage(t *testing.T) {
	t.Run("shared", func(t *testing.T) {
		m := maps.NewCgroupStorage(maps.CgroupStorageKeySize, 8)
		env := &ctx.Env{Task: &ctx.Task{CgroupID: 77}}
		for want := uint64(1); want <= 3; want++ {
			if got := runWith(t, localCounter(), ctx.NewRawTracepoint(), env, m); got != want {
				t.Fatalf("run %d: counter = %d", want, got)
			}
		}
		key := make([]byte, 16)
		key[0] = 77
		if v := m.Lookup(key); v == nil || u64(v) != 3 {
			t.Errorf("storage of cgroup 77 = %v, want 3", v)
		}
		if m.Len() != 1 {
			t.Errorf("%d storages, want 1", m.Len())
		}
	})
	t.Run("one storage per cgroup", func(t *testing.T) {
		m := maps.NewCgroupStorage(maps.CgroupStorageIDKeySize, 8)
		for _, id := range []uint64{1, 2, 1} {
			runWith(t, localCounter(), ctx.NewRawTracepoint(), &ctx.Env{Task: &ctx.Task{CgroupID: id}}, m)
		}
		if u64(m.Local(1)) != 2 || u64(m.Local(2)) != 1 {
			t.Errorf("cgroup 1: %d, cgroup 2: %d, want 2 and 1", u64(m.Local(1)), u64(m.Local(2)))
		}
	})
	t.Run("without a task the cgroup is 0", func(t *testing.T) {
		m := maps.NewCgroupStorage(maps.CgroupStorageKeySize, 8)
		runWith(t, localCounter(), ctx.NewRawTracepoint(), &ctx.Env{}, m)
		if u64(m.Local(0)) != 1 {
			t.Error("the run did not use the storage of cgroup 0")
		}
	})
	t.Run("attach type of the map", func(t *testing.T) {
		m := maps.NewCgroupStorage(maps.CgroupStorageKeySize, 8, maps.WithCgroupAttachType(3))
		runWith(t, localCounter(), ctx.NewRawTracepoint(), &ctx.Env{Task: &ctx.Task{CgroupID: 5}}, m)
		if got := m.Attach(5, 3); u64(got) != 1 {
			t.Errorf("storage (5, 3) = %d, want 1", u64(got))
		}
		if m.Len() != 1 {
			t.Errorf("%d storages, want 1", m.Len())
		}
	})
	t.Run("per CPU", func(t *testing.T) {
		m := maps.NewPerCPUCgroupStorage(maps.CgroupStorageKeySize, 8, 4)
		for _, cpu := range []uint32{0, 3, 3} {
			runWith(t, localCounter(), ctx.NewRawTracepoint(), &ctx.Env{CPU: cpu, Task: &ctx.Task{CgroupID: 9}}, m)
		}
		key := make([]byte, 16)
		key[0] = 9
		all := m.LookupAll(key)
		if len(all) != 32 || u64(all[0:]) != 1 || u64(all[8:]) != 0 || u64(all[16:]) != 0 || u64(all[24:]) != 2 {
			t.Errorf("per-CPU values = %v, want 1 0 0 2", all)
		}
	})
}

func TestGetLocalStorageRejectsOtherMaps(t *testing.T) {
	vm, err := New(localCounter(), WithMaps(maps.NewArray(8, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vm.Run(nil); !errors.Is(err, bpf.ErrInvalidProgram) {
		t.Errorf("err = %v, want ErrInvalidProgram", err)
	}
}

func TestKtimeGetCoarse(t *testing.T) {
	insns := prog(callH(HelperKtimeGetCoarseNS), exit())
	for _, tc := range []struct {
		name  string
		clock uint64
		want  uint64
	}{
		{"on a tick", 8 * jiffyNS, 8 * jiffyNS},
		{"inside a tick", 8*jiffyNS + 3_999_999, 8 * jiffyNS},
		{"start", 123, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vm, err := New(insns, WithHelpers(DefaultHelpers(WithClock(func() uint64 { return tc.clock }))))
			if err != nil {
				t.Fatal(err)
			}
			if got, err := vm.Run(nil); err != nil || got != tc.want {
				t.Errorf("= %d, %v, want %d", got, err, tc.want)
			}
		})
	}
	t.Run("Env.Now wins", func(t *testing.T) {
		env := &ctx.Env{Now: func() uint64 { return 5*jiffyNS + 1 }}
		if got := runWith(t, insns, ctx.NewRawTracepoint(), env); got != 5*jiffyNS {
			t.Errorf("= %d, want %d", got, 5*jiffyNS)
		}
	})
}
