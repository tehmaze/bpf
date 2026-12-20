package ebpf

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// stackIDProg calls bpf_get_stackid(ctx, map 0, flags).
func stackIDProg(flags int32) []Instruction {
	return prog(ldMap(R2, 0), movK(R3, flags), callH(HelperGetStackID), exit())
}

// stackProg calls bpf_get_stack(ctx, fp-64, size, flags) on a buffer filled
// with 0xff and returns r0, or with read the 64-bit word at fp-64+read.
func stackProg(size, flags int32, read int16) []Instruction {
	p := []any{}
	for i := range 8 {
		p = append(p, st(SizeDW, R10, int16(-64+8*i), -1))
	}
	p = append(p, movX(R2, R10), alu64K(ALUAdd, R2, -64), movK(R3, size), movK(R4, flags), callH(HelperGetStack))
	if read >= 0 {
		p = append(p, ldx(SizeDW, R0, R10, -64+read))
	}
	return prog(append(p, exit())...)
}

func runStack(t *testing.T, env *ctx.Env, m maps.Map, insns []Instruction) uint64 {
	t.Helper()
	var opts []Option
	if m != nil {
		opts = append(opts, WithMaps(m))
	}
	vm, err := New(insns, opts...)
	if err != nil {
		t.Fatal(err)
	}
	r, err := vm.RunContext(ctx.NewRegs(ctx.ArchX86_64), env)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func stackMap(t *testing.T, valueSize, entries, flags uint32) *maps.StackTrace {
	t.Helper()
	m, err := maps.NewStackTrace(valueSize, entries, flags)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestGetStackID(t *testing.T) {
	env := &ctx.Env{
		KernelStack: []uint64{0xa1, 0xa2, 0xa3, 0xa4},
		UserStack:   []uint64{0xb1, 0xb2},
	}
	const eexist = 17
	t.Run("stores the stack", func(t *testing.T) {
		m := stackMap(t, 32, 64, 0)
		id := runStack(t, env, m, stackIDProg(0))
		got, ok := m.Frames(uint32(id))
		if !ok || len(got) != 4 || got[0] != 0xa1 || got[3] != 0xa4 {
			t.Fatalf("id %d holds %#x, %v", id, got, ok)
		}
		if again := runStack(t, env, m, stackIDProg(0)); again != id {
			t.Errorf("same stack got id %d, then %d", id, again)
		}
	})
	t.Run("skip and user stack", func(t *testing.T) {
		m := stackMap(t, 32, 64, 0)
		id := runStack(t, env, m, stackIDProg(2))
		if got, _ := m.Frames(uint32(id)); len(got) != 2 || got[0] != 0xa3 {
			t.Errorf("skip 2: %#x", got)
		}
		id = runStack(t, env, m, stackIDProg(1<<8))
		if got, _ := m.Frames(uint32(id)); len(got) != 2 || got[0] != 0xb1 {
			t.Errorf("user stack: %#x", got)
		}
	})
	t.Run("truncates to the value size", func(t *testing.T) {
		m := stackMap(t, 16, 64, 0)
		id := runStack(t, env, m, stackIDProg(1))
		if got, _ := m.Frames(uint32(id)); len(got) != 2 || got[0] != 0xa2 || got[1] != 0xa3 {
			t.Errorf("frames %#x, want a2 a3", got)
		}
	})
	t.Run("errors", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			env   *ctx.Env
			flags int32
			want  uint64
		}{
			{"unknown flag", env, 1 << 11, negE(eINVAL)},
			{"unknown high flag", env, 1 << 20, negE(eINVAL)},
			{"skip all", env, 4, negE(eFAULT)},
			{"no user stack", &ctx.Env{KernelStack: env.KernelStack}, 1 << 8, negE(eFAULT)},
			{"no stack", &ctx.Env{}, 0, negE(eFAULT)},
		} {
			if got := runStack(t, tc.env, stackMap(t, 32, 64, 0), stackIDProg(tc.flags)); got != tc.want {
				t.Errorf("%s: %#x, want %#x", tc.name, got, tc.want)
			}
		}
	})
	t.Run("another map type", func(t *testing.T) {
		if got := runStack(t, env, maps.NewArray(8, 4), stackIDProg(0)); got != negE(eINVAL) {
			t.Errorf("array: %#x, want -EINVAL", got)
		}
	})
	t.Run("collision", func(t *testing.T) {
		// One bucket, so any two different stacks collide.
		m := stackMap(t, 32, 1, 0)
		runStack(t, env, m, stackIDProg(0))
		other := &ctx.Env{KernelStack: []uint64{1, 2}}
		if got := runStack(t, other, m, stackIDProg(0)); got != negE(eexist) {
			t.Errorf("different stack: %#x, want -EEXIST", got)
		}
		if got := runStack(t, other, m, stackIDProg(1<<10)); got != 0 {
			t.Errorf("with reuse: %#x, want id 0", got)
		}
		if got, _ := m.Frames(0); len(got) != 2 || got[0] != 1 {
			t.Errorf("after reuse: %#x", got)
		}
		if got := runStack(t, env, m, stackIDProg(1<<9)); got != negE(eexist) {
			t.Errorf("fast compare of a different stack: %#x, want -EEXIST", got)
		}
	})
}

func TestGetStack(t *testing.T) {
	env := &ctx.Env{
		KernelStack: []uint64{0xa1, 0xa2, 0xa3},
		UserStack:   []uint64{0xb1, 0xb2},
	}
	word := func(off int16, size, flags int32) uint64 { return runStack(t, env, nil, stackProg(size, flags, off)) }
	ret := func(size, flags int32) uint64 { return runStack(t, env, nil, stackProg(size, flags, -1)) }

	t.Run("copies and zero-fills", func(t *testing.T) {
		if got := ret(40, 0); got != 24 {
			t.Errorf("returned %d, want 24", int64(got))
		}
		for off, want := range map[int16]uint64{0: 0xa1, 16: 0xa3, 24: 0, 32: 0} {
			if got := word(off, 40, 0); got != want {
				t.Errorf("word at %d = %#x, want %#x", off, got, want)
			}
		}
	})
	t.Run("truncates to the buffer", func(t *testing.T) {
		if got := ret(16, 0); got != 16 {
			t.Errorf("returned %d, want 16", int64(got))
		}
		if got := word(16, 16, 0); got != 0xffffffffffffffff {
			t.Errorf("word past the buffer = %#x, want untouched", got)
		}
	})
	t.Run("skip and user stack", func(t *testing.T) {
		if got := word(0, 16, 1); got != 0xa2 {
			t.Errorf("skip 1: %#x", got)
		}
		if got := word(0, 16, 1<<8); got != 0xb1 {
			t.Errorf("user: %#x", got)
		}
	})
	t.Run("build id records", func(t *testing.T) {
		const flags = 1<<8 | 1<<11
		if got := ret(64, flags); got != 64 {
			t.Errorf("returned %d, want 64", int64(got))
		}
		if got := word(0, 64, flags); got&0xffffffff != uint64(maps.StackBuildIDIP) {
			t.Errorf("status word %#x, want IP", got)
		}
		if got := word(24, 64, flags); got != 0xb1 {
			t.Errorf("address of entry 0 = %#x", got)
		}
		if got := word(56, 64, flags); got != 0xb2 {
			t.Errorf("address of entry 1 = %#x", got)
		}
	})
	t.Run("size zero and skip of the whole stack succeed", func(t *testing.T) {
		for _, flags := range []int32{0, 3, 1 << 8} {
			if got := ret(0, flags); got != 0 {
				t.Errorf("size 0 flags %#x: %#x, want 0", flags, got)
			}
		}
		if got := ret(16, 3); got != 0 {
			t.Errorf("skip of all 3 frames: %#x, want 0", got)
		}
	})
	t.Run("errors", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			size, flags int32
			want        uint64
		}{
			{"unknown flag", 16, 1 << 9, negE(eINVAL)},
			{"build id without user", 32, 1 << 11, negE(eINVAL)},
			{"size not a multiple of 8", 12, 0, negE(eINVAL)},
			{"build id size not a multiple of 32", 40, 1<<8 | 1<<11, negE(eINVAL)},
			{"skip past the stack", 16, 4, negE(eFAULT)},
			{"skip past the stack, size 0", 0, 4, negE(eFAULT)},
		} {
			if got := ret(tc.size, tc.flags); got != tc.want {
				t.Errorf("%s: %#x, want %#x", tc.name, got, tc.want)
			}
		}
		// The buffer is cleared after every error.
		if got := word(0, 12, 0); got != 0 {
			t.Errorf("buffer after a bad size = %#x, want 0", got)
		}
		if got := word(0, 16, 1<<9); got != 0 {
			t.Errorf("buffer after an unknown flag = %#x, want 0", got)
		}
	})
}
