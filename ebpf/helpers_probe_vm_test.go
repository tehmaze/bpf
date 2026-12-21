package ebpf

import (
	"bytes"
	"testing"

	"github.com/tehmaze/bpf/ebpf/ctx"
)

// probeVM is a traceRun with a second guest region standing for a stack, a
// map value or the packet, filled with a known pattern.
func newProbeVM(t *testing.T, env *ctx.Env, c ctx.Context) *traceRun {
	t.Helper()
	r := newTraceRun(t, env, c, 16)
	if c != nil {
		r.m.layout = c.Layout()
	}
	return r
}

func TestProbeReadVMMemory(t *testing.T) {
	kernel, user := newMemories(t)
	env := &ctx.Env{Kernel: kernel, User: user}
	src := []byte("0123456789abcdef")
	kernelSide := []int32{HelperProbeRead, HelperProbeReadKernel}
	userSide := []int32{HelperProbeReadUser, HelperCopyFromUser}

	t.Run("stack and map value, kernel side", func(t *testing.T) {
		for _, id := range kernelSide {
			for _, region := range []string{"stack", "map value"} {
				r := newProbeVM(t, env, nil)
				var ptr uint64
				if region == "stack" {
					r.m.enterFrame(0)
					copy(r.m.stacks[0][stackSize-16:], src)
					ptr = stackPtr(0) - 16
				} else {
					var err error
					if ptr, err = r.m.mapRegion(append([]byte(nil), src...), true); err != nil {
						t.Fatal(err)
					}
				}
				if got := r.call(id, r.ptr, 8, ptr+4); got != 0 || string(r.buf[:8]) != "456789ab" {
					t.Errorf("helper %d on %s = %#x, %q", id, region, got, r.buf[:8])
				}
				if got := r.call(id, r.ptr, 8, ptr+12); got != negE(eFAULT) || !bytes.Equal(r.buf[:8], make([]byte, 8)) {
					t.Errorf("helper %d past the end of %s = %#x, %q", id, region, got, r.buf[:8])
				}
			}
		}
	})

	t.Run("user side refuses VM memory", func(t *testing.T) {
		for _, id := range userSide {
			r := newProbeVM(t, env, nil)
			r.m.enterFrame(0)
			copy(r.m.stacks[0][stackSize-16:], src)
			r.buf[0] = 9
			if got := r.call(id, r.ptr, 4, stackPtr(0)-16); got != negE(eFAULT) || r.buf[0] != 0 {
				t.Errorf("helper %d = %#x, buf %v", id, got, r.buf[:4])
			}
		}
	})

	t.Run("strings", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			id   int32
			src  string
			size uint64
			ret  uint64
			want string
		}{
			{"kernel", HelperProbeReadKernelStr, "abc\x00zzzz", 8, 4, "abc\x00"},
			{"compat", HelperProbeReadStr, "abc\x00zzzz", 8, 4, "abc\x00"},
			{"truncated", HelperProbeReadKernelStr, "abcdefgh", 4, 4, "abc\x00"},
			{"cut at the region end", HelperProbeReadKernelStr, "abcdefgh", 16, 9, "abcdefgh\x00"},
			{"user side", HelperProbeReadUserStr, "abc\x00zzzz", 8, negE(eFAULT), "\x00\x00\x00\x00\x00\x00\x00\x00"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				r := newProbeVM(t, env, nil)
				ptr, err := r.m.mapRegion([]byte(tc.src), true)
				if err != nil {
					t.Fatal(err)
				}
				if got := r.call(tc.id, r.ptr, tc.size, ptr); got != tc.ret {
					t.Fatalf("ret = %#x, want %#x", got, tc.ret)
				}
				if got := string(r.buf[:len(tc.want)]); got != tc.want {
					t.Errorf("dst = %q, want %q", got, tc.want)
				}
			})
		}
	})

	t.Run("kernel memory behind the VM regions", func(t *testing.T) {
		r := newProbeVM(t, env, nil)
		if got := r.call(HelperProbeReadKernel, r.ptr, 4, 0xffff888000002000); got != 0 || string(r.buf[:4]) != "\x01\x02\x03\x04" {
			t.Errorf("ret = %#x, buf %v", got, r.buf[:4])
		}
	})
}

func TestProbeReadContext(t *testing.T) {
	args := []uint64{0x1111111122222222, 0x3333333344444444, 0x0102030405060708}
	raw := ctx.NewRawTracepoint(args...)
	env := &ctx.Env{}
	const ctxPtr = uint64(regionCtx) << 32

	for _, tc := range []struct {
		name string
		id   int32
		off  uint64
		size uint64
		ret  uint64
		want []byte
	}{
		{"arg 1", HelperProbeReadKernel, 8, 8, 0, []byte{0x44, 0x44, 0x44, 0x44, 0x33, 0x33, 0x33, 0x33}},
		{"legacy", HelperProbeRead, 16, 8, 0, []byte{8, 7, 6, 5, 4, 3, 2, 1}},
		{"unaligned span", HelperProbeReadKernel, 13, 7, 0, []byte{0x33, 0x33, 0x33, 0x08, 0x07, 0x06, 0x05}},
		{"single byte", HelperProbeReadKernel, 23, 1, 0, []byte{0x01}},
		{"past the arguments", HelperProbeReadKernel, 90, 8, negE(eFAULT), make([]byte, 8)},
		{"user side", HelperProbeReadUser, 8, 8, negE(eFAULT), make([]byte, 8)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newProbeVM(t, env, raw)
			if got := r.call(tc.id, r.ptr, tc.size, ctxPtr+tc.off); got != tc.ret {
				t.Fatalf("ret = %#x, want %#x", got, tc.ret)
			}
			if !bytes.Equal(r.buf[:tc.size], tc.want) {
				t.Errorf("dst = %x, want %x", r.buf[:tc.size], tc.want)
			}
		})
	}

	t.Run("string", func(t *testing.T) {
		r := newProbeVM(t, env, ctx.NewRawTracepoint(0x0000636261)) // "abc"
		if got := r.call(HelperProbeReadKernelStr, r.ptr, 8, ctxPtr); got != 4 || string(r.buf[:4]) != "abc\x00" {
			t.Errorf("ret = %d, buf %q", got, r.buf[:4])
		}
	})

	t.Run("pt_regs", func(t *testing.T) {
		regs := ctx.NewRegs(ctx.ArchX86_64)
		regs.SetArg(1, 0xdeadbeef)
		r := newProbeVM(t, env, regs)
		off := uint64(regsOffset(t, regs))
		got := r.call(HelperProbeReadKernel, r.ptr, 8, ctxPtr+off)
		if got != 0 || le.Uint64(r.buf[:8]) != 0xdeadbeef {
			t.Errorf("ret = %#x, buf %x", got, r.buf[:8])
		}
	})
}

// regsOffset finds the offset of argument 1 by comparing the bytes: the
// first 8-aligned offset that holds the value set by SetArg.
func regsOffset(t *testing.T, regs *ctx.Regs) int {
	t.Helper()
	b := regs.Bytes()
	for i := 0; i+8 <= len(b); i += 8 {
		if le.Uint64(b[i:]) == 0xdeadbeef {
			return i
		}
	}
	t.Fatal("argument not found in pt_regs")
	return 0
}

func TestHelperSetLookup(t *testing.T) {
	set := DefaultHelpers()
	orig, ok := set.Lookup(HelperProbeRead)
	if !ok || orig == nil {
		t.Fatal("Lookup(probe_read) = false")
	}
	if _, ok := set.Lookup(9999); ok {
		t.Error("Lookup of an unknown helper succeeded")
	}
	calls := 0
	set.Register(HelperProbeRead, func(c *Call) (uint64, error) {
		calls++
		return orig(c)
	})
	r := &traceRun{t: t, m: newMachine(), set: set, buf: make([]byte, 4)}
	ptr, err := r.m.mapRegion(r.buf, true)
	if err != nil {
		t.Fatal(err)
	}
	if got := r.call(HelperProbeRead, ptr, 4, 0x1000); got != negE(eFAULT) || calls != 1 {
		t.Errorf("wrapped helper = %#x after %d calls", got, calls)
	}
}

func TestKfuncSetLookup(t *testing.T) {
	set := DefaultKfuncs()
	if fn, ok := set.Lookup("bpf_strnstr"); !ok || fn == nil {
		t.Error("Lookup(bpf_strnstr) failed")
	}
	if _, ok := set.Lookup("no_such_kfunc"); ok {
		t.Error("Lookup of an unknown kfunc succeeded")
	}
}
