package ctx

import (
	"errors"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

func TestTracingLoad(t *testing.T) {
	c := NewTracing([]uint64{0x11, 0x22}, 0x33, true)
	if c.NumArgs() != 2 || c.Arg(1) != 0x22 || c.Arg(2) != 0 || c.Arg(-1) != 0 {
		t.Error("Arg and NumArgs disagree with the arguments")
	}
	if r, ok := c.Ret(); !ok || r != 0x33 {
		t.Errorf("Ret = %#x, %v", r, ok)
	}
	if c.Layout().Type != progs.TypeTracing {
		t.Errorf("layout type %v", c.Layout().Type)
	}
	for off, want := range map[uint32]uint64{0: 0x11, 8: 0x22, 16: 0x33} {
		if _, err := c.Layout().Access(off, 8, false, bpf.KernelVersion{}); err != nil {
			t.Errorf("Access(%d): %v", off, err)
		}
		if v, err := c.Load(off, 8); err != nil || v.V != want || v.Kind != KindScalar {
			t.Errorf("Load(%d) = %+v, %v; want %#x", off, v, err, want)
		}
	}
	for _, tc := range []struct {
		off, size uint32
		write     bool
	}{
		{24, 8, false}, {0, 4, false}, {4, 8, false}, {0, 8, true},
	} {
		if _, err := c.Layout().Access(tc.off, tc.size, tc.write, bpf.KernelVersion{}); !errors.Is(err, ErrAccess) {
			t.Errorf("Access(%+v) = %v, want ErrAccess", tc, err)
		}
	}
	if err := c.Store(0, 8, 1); !errors.Is(err, ErrAccess) {
		t.Errorf("Store = %v", err)
	}
}

func TestTracingWithoutReturn(t *testing.T) {
	c := NewTracing([]uint64{1}, 99, false)
	if r, ok := c.Ret(); ok || r != 0 {
		t.Errorf("Ret = %d, %v; want none", r, ok)
	}
	if _, err := c.Layout().Access(8, 8, false, bpf.KernelVersion{}); !errors.Is(err, ErrAccess) {
		t.Errorf("load of the missing return value: %v", err)
	}
	if got := NewTracing(nil, 0, false).Layout().Size; got != 0 {
		t.Errorf("empty layout size %d", got)
	}
}

func TestTracingTooManyArgs(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("13 arguments did not panic")
		}
	}()
	NewTracing(make([]uint64, 13), 0, false)
}

// funcProto adds a FUNC_PROTO with the return type ret and the parameter
// types params (type 0 is void, as a variadic prototype ends in), and a FUNC
// named name that has it.
func (b *specBuilder) funcProto(name string, ret uint32, params ...uint32) uint32 {
	var extra []uint32
	for i, p := range params {
		pname := ""
		if p != 0 {
			pname = "a" + string(rune('a'+i))
		}
		extra = append(extra, b.str(pname), p)
	}
	proto := b.add(btf.KindFuncProto, "", false, uint32(len(params)), ret, extra...)
	return b.add(btf.KindFunc, name, false, 1, proto)
}

// trampolineSpec has the kernel functions that the tests attach to, as their
// prototypes are in a kernel's BTF.
func trampolineSpec(t testing.TB) *btf.Spec {
	b := newSpecBuilder()
	i32 := b.int("int", 4)
	u64 := b.int("unsigned long", 8)
	file := b.strct("file", 16, member{name: "f_mode", typ: u64})
	filePtr := b.ptr(file)
	task := b.strct("task_struct", 16, member{name: "x", typ: u64})
	taskPtr := b.ptr(task)
	s8 := b.strct("s8", 8, member{name: "a", typ: u64})
	s16 := b.strct("s16", 16, member{name: "a", typ: u64}, member{name: "b", typ: u64, bit: 64})
	s24 := b.strct("s24", 24, member{name: "a", typ: u64})
	s16T := b.ref(btf.KindTypedef, "s16_t", b.ref(btf.KindConst, "", s16))
	voidT := b.ref(btf.KindTypedef, "void_t", b.ref(btf.KindConst, "", 0))

	b.funcProto("bpf_lsm_file_open", i32, filePtr)
	b.funcProto("bpf_lsm_task_free", 0, taskPtr)
	b.funcProto("bpf_fentry_test1", i32, i32)
	b.funcProto("bpf_fentry_test8", i32, taskPtr, taskPtr, taskPtr, taskPtr, taskPtr, taskPtr, taskPtr, taskPtr)
	b.funcProto("bpf_modify_return_test", i32, b.ptr(i32), i32)
	b.funcProto("by_value8", 0, s8, i32)
	b.funcProto("by_value16", i32, s16, i32)
	b.funcProto("by_typedef16", i32, s16T)
	b.funcProto("by_value24", i32, s24)
	b.funcProto("variadic", i32, i32, 0)
	b.funcProto("returns_void_t", voidT, i32)
	// Six two-slot structs fit exactly, a seventh argument does not.
	b.funcProto("twelve", i32, s16, s16, s16, s16, s16, s16)
	b.funcProto("thirteen", i32, s16, s16, s16, s16, s16, s16, i32)
	return b.spec(t)
}

func TestNewTracingFunc(t *testing.T) {
	spec := trampolineSpec(t)
	tests := []struct {
		name    string
		at      progs.AttachType
		fn      string
		args    []uint64
		wantRet bool
		slots   int
	}{
		{"lsm with return", progs.AttachLSMMAC, "file_open", []uint64{1}, true, 1},
		{"lsm void hook", progs.AttachLSMMAC, "task_free", []uint64{1}, false, 1},
		{"fentry has no return", progs.AttachTraceFentry, "bpf_fentry_test1", []uint64{1}, false, 1},
		{"fexit", progs.AttachTraceFexit, "bpf_fentry_test1", []uint64{1}, true, 1},
		{"fmod_ret", progs.AttachModifyReturn, "bpf_modify_return_test", []uint64{1, 2}, true, 2},
		{"eight arguments", progs.AttachTraceFexit, "bpf_fentry_test8", make([]uint64, 8), true, 8},
		{"struct of 8 bytes", progs.AttachTraceFexit, "by_value8", []uint64{1, 2}, false, 2},
		{"struct of 16 bytes takes two slots", progs.AttachTraceFexit, "by_value16", []uint64{1, 2, 3}, true, 3},
		{"typedef and const are stripped", progs.AttachTraceFexit, "by_typedef16", []uint64{1, 2}, true, 2},
		{"void behind a typedef", progs.AttachTraceFexit, "returns_void_t", []uint64{1}, false, 1},
		{"twelve slots", progs.AttachTraceFentry, "twelve", make([]uint64, 12), false, 12},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewTracingFunc(spec, tc.at, tc.fn, tc.args...)
			if err != nil {
				t.Fatal(err)
			}
			if c.NumArgs() != tc.slots {
				t.Errorf("NumArgs = %d, want %d", c.NumArgs(), tc.slots)
			}
			if _, has := c.Ret(); has != tc.wantRet {
				t.Errorf("has return = %v, want %v", has, tc.wantRet)
			}
			for i, a := range tc.args {
				if c.Arg(i) != a {
					t.Errorf("Arg(%d) = %d, want %d", i, c.Arg(i), a)
				}
			}
			want := uint32(tc.slots) * 8
			if tc.wantRet {
				want += 8
			}
			if c.Layout().Size != want {
				t.Errorf("layout size = %d, want %d", c.Layout().Size, want)
			}
		})
	}
}

func TestNewTracingFuncErrors(t *testing.T) {
	spec := trampolineSpec(t)
	tests := []struct {
		name string
		at   progs.AttachType
		fn   string
		args []uint64
		want error
	}{
		{"unknown function", progs.AttachTraceFentry, "nope", nil, ErrNoFunc},
		{"lsm hook needs no prefix", progs.AttachLSMMAC, "bpf_lsm_file_open", []uint64{1}, ErrNoFunc},
		{"plain function is not an lsm hook", progs.AttachLSMMAC, "bpf_fentry_test1", []uint64{1}, ErrNoFunc},
		{"too few arguments", progs.AttachTraceFexit, "bpf_modify_return_test", []uint64{1}, ErrArgCount},
		{"too many arguments", progs.AttachTraceFexit, "bpf_fentry_test1", []uint64{1, 2}, ErrArgCount},
		{"two-slot struct counted once", progs.AttachTraceFexit, "by_value16", []uint64{1, 2}, ErrArgCount},
		{"struct of 24 bytes", progs.AttachTraceFexit, "by_value24", []uint64{1}, ErrBadProto},
		{"variadic", progs.AttachTraceFexit, "variadic", []uint64{1}, ErrBadProto},
		{"thirteen slots", progs.AttachTraceFentry, "thirteen", make([]uint64, 13), ErrBadProto},
		{"kprobe attach type", progs.AttachType(0), "bpf_fentry_test1", []uint64{1}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewTracingFunc(spec, tc.at, tc.fn, tc.args...)
			if err == nil {
				t.Fatalf("got %v, want an error", c)
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Errorf("error = %v, want %v", err, tc.want)
			}
		})
	}
	_, err := NewTracingFunc(spec, progs.AttachTraceFexit, "bpf_modify_return_test", 1)
	if err == nil || !strings.Contains(err.Error(), "2") || !strings.Contains(err.Error(), "1") {
		t.Errorf("argument count error %v names neither number", err)
	}
}

func TestTracingSetRet(t *testing.T) {
	c, err := NewTracingFunc(trampolineSpec(t), progs.AttachTraceFexit, "bpf_fentry_test1", 7)
	if err != nil {
		t.Fatal(err)
	}
	if v, has := c.Ret(); !has || v != 0 {
		t.Errorf("Ret before SetRet = %d, %v; want 0, true", v, has)
	}
	c.SetRet(0xfeed)
	if v, _ := c.Ret(); v != 0xfeed {
		t.Errorf("Ret = %#x, want 0xfeed", v)
	}
	got, err := c.Load(8, 8)
	if err != nil || got.V != 0xfeed {
		t.Errorf("Load(8) = %v, %v; want 0xfeed", got, err)
	}

	defer func() {
		if recover() == nil {
			t.Error("SetRet on fentry did not panic")
		}
	}()
	NewTracing([]uint64{1}, 0, false).SetRet(1)
}

func TestTracingReadFrame(t *testing.T) {
	tc := NewTracing([]uint64{0x1122334455667788}, 0xfffffffffffffff3, true)
	tests := []struct {
		name string
		off  uint32
		n    int
		want []byte
		ok   bool
	}{
		{"argument", 0, 8, []byte{0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11}, true},
		{"return value", 8, 8, []byte{0xf3, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, true},
		{"unaligned", 4, 4, []byte{0x44, 0x33, 0x22, 0x11}, true},
		{"past the arguments", 16, 24, make([]byte, 24), true},
		{"last byte of the frame", 103, 1, []byte{0}, true},
		{"past the frame", 100, 8, nil, false},
		{"empty", 0, 0, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dst := make([]byte, tt.n)
			if ok := tc.ReadFrame(dst, tt.off); ok != tt.ok {
				t.Fatalf("ReadFrame = %v, want %v", ok, tt.ok)
			}
			if tt.ok && string(dst) != string(tt.want) {
				t.Errorf("ReadFrame = %x, want %x", dst, tt.want)
			}
		})
	}
	fentry := NewTracing([]uint64{1, 2}, 99, false)
	dst := make([]byte, 8)
	if !fentry.ReadFrame(dst, 16) || string(dst) != string(make([]byte, 8)) {
		t.Errorf("fentry frame after the arguments = %x, want zeros", dst)
	}
}

// TestTracingNarrowLoad checks the narrow loads of a context built from a
// prototype, as the oracle runs show them: an integer slot takes loads of
// 1, 2 and 4 bytes at the start of the slot and nowhere else; a pointer slot
// takes them up to Linux 6.1.
func TestTracingNarrowLoad(t *testing.T) {
	spec := trampolineSpec(t)
	const slot = 0x1122334455667788
	v61 := bpf.KernelVersion{Major: 6, Minor: 1}
	v66 := bpf.KernelVersion{Major: 6, Minor: 6}
	tests := []struct {
		name      string
		at        progs.AttachType
		fn        string
		v         bpf.KernelVersion
		off, size uint32
		want      uint64
		refused   bool
	}{
		{"int arg, 4 bytes at 0", progs.AttachTraceFentry, "bpf_fentry_test1", v66, 0, 4, 0x55667788, false},
		{"int arg, 2 bytes at 0", progs.AttachTraceFentry, "bpf_fentry_test1", v66, 0, 2, 0x7788, false},
		{"int arg, 1 byte at 0", progs.AttachTraceFentry, "bpf_fentry_test1", v66, 0, 1, 0x88, false},
		{"int arg, 4 bytes at 4", progs.AttachTraceFentry, "bpf_fentry_test1", v66, 4, 4, 0, true},
		{"int arg, 1 byte at 1", progs.AttachTraceFentry, "bpf_fentry_test1", v66, 1, 1, 0, true},
		{"int arg, 8 bytes at 4", progs.AttachTraceFentry, "bpf_fentry_test1", v66, 4, 8, 0, true},
		{"pointer arg, 4 bytes at 0 on 6.1", progs.AttachLSMMAC, "file_open", v61, 0, 4, 0x55667788, false},
		{"pointer arg, 4 bytes at 0 on 6.6", progs.AttachLSMMAC, "file_open", v66, 0, 4, 0, true},
		{"pointer arg, 4 bytes at 0 on the newest", progs.AttachLSMMAC, "file_open", bpf.KernelVersion{}, 0, 4, 0, true},
		{"pointer arg, 4 bytes at 4 on 6.1", progs.AttachLSMMAC, "file_open", v61, 4, 4, 0, true},
		{"pointer arg, 8 bytes", progs.AttachLSMMAC, "file_open", v66, 0, 8, slot, false},
		{"int return slot, 4 bytes at 8", progs.AttachTraceFexit, "bpf_fentry_test1", v66, 8, 4, 0x55667788, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewTracingFunc(spec, tc.at, tc.fn, slot)
			if err != nil {
				t.Fatal(err)
			}
			if tc.off >= 8 {
				c.SetRet(slot)
			}
			_, err = c.Layout().Access(tc.off, tc.size, false, tc.v)
			if tc.refused {
				if !errors.Is(err, ErrAccess) {
					t.Fatalf("Access = %v, want ErrAccess", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Access: %v", err)
			}
			if v, err := c.Load(tc.off, tc.size); err != nil || v.V != tc.want {
				t.Errorf("Load = %#x, %v; want %#x", v.V, err, tc.want)
			}
		})
	}
	untyped := NewTracing([]uint64{slot}, 0, false)
	if _, err := untyped.Layout().Access(0, 4, false, v61); !errors.Is(err, ErrAccess) {
		t.Errorf("a context without types takes a narrow load: %v", err)
	}
}

// TestTracingLSMStore checks the windows in which an lsm context takes
// stores, and that a store changes the slot.
func TestTracingLSMStore(t *testing.T) {
	spec := trampolineSpec(t)
	c, err := NewTracingFunc(spec, progs.AttachLSMMAC, "file_open", 0x1122334455667788)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		v    bpf.KernelVersion
		want bool
	}{
		{bpf.KernelVersion{Major: 5, Minor: 10}, true},
		{bpf.KernelVersion{Major: 6, Minor: 1}, false},
		{bpf.KernelVersion{Major: 6, Minor: 18}, false},
		{bpf.KernelVersion{Major: 6, Minor: 19}, true},
		{bpf.KernelVersion{Major: 7, Minor: 2}, true},
		{bpf.KernelVersion{Major: 7, Minor: 3}, false},
		{bpf.KernelVersion{}, false},
	} {
		_, err := c.Layout().Access(8, 4, true, tc.v)
		if (err == nil) != tc.want {
			t.Errorf("store of 4 bytes into ret on %v: %v, want accepted %v", tc.v, err, tc.want)
		}
	}
	if err := c.Store(8, 2, 0xbeef1234); err != nil {
		t.Fatal(err)
	}
	if v, _ := c.Load(8, 8); v.V != 0x1234 {
		t.Errorf("ret after the store = %#x", v.V)
	}
	if _, err := mustTracingFentry(t, spec).Layout().Access(0, 8, true, bpf.KernelVersion{Major: 5, Minor: 10}); !errors.Is(err, ErrAccess) {
		t.Errorf("fentry takes a store: %v", err)
	}
}

func mustTracingFentry(t *testing.T, spec *btf.Spec) *Tracing {
	t.Helper()
	c, err := NewTracingFunc(spec, progs.AttachTraceFentry, "bpf_fentry_test1", 1)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
