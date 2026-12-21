package verifier

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

func asError(t *testing.T, err error) *Error {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("error %v is not an *Error", err)
	}
	return e
}

func TestStackSpillFill(t *testing.T) {
	ctx := newPtr(PtrToCtx, 4)
	fp := newPtr(PtrToStack, -16)
	mv := newPtr(PtrToMapValue, 8)
	mv.Map = &MapSpec{Name: "m", KeySize: 4, ValueSize: 16}
	mv.ID = 3

	tests := []struct {
		name string
		val  regState
	}{
		{"ctx pointer", ctx},
		{"stack pointer", fp},
		{"map value pointer", mv},
		{"const scalar", constScalar(0x1234)},
		{"unknown scalar", unknownScalar()},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newStack(512, false)
			if err := s.write(10, -24, 8, tc.val, false); err != nil {
				t.Fatal(err)
			}
			got, err := s.read(10, -24, 8)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.val {
				t.Errorf("fill = %v, want %v", got, tc.val)
			}
			if s.depth() != 24 {
				t.Errorf("depth = %d, want 24", s.depth())
			}
		})
	}
}

func TestStackNarrowRead(t *testing.T) {
	s := newStack(64, false)
	s.opts = stackOpts{wideFill: true}
	if err := s.write(10, -8, 8, constScalar(0x1122334455667788), false); err != nil {
		t.Fatal(err)
	}
	// A read at the start of the spill yields its low part; one that starts
	// inside it yields an unknown value of its size, as in the kernel.
	tests := []struct {
		off, size int
		want      uint64
		known     bool
	}{
		{-8, 4, 0x55667788, true},
		{-4, 4, 0, false},
		{-8, 1, 0x88, true},
		{-7, 2, 0, false},
	}
	for _, tc := range tests {
		got, err := s.read(10, tc.off, tc.size)
		if err != nil {
			t.Fatal(err)
		}
		v, ok := got.Var.IsConst()
		switch {
		case tc.known && (!ok || v != tc.want):
			t.Errorf("read %d+%d = %v, want const %#x", tc.off, tc.size, got, tc.want)
		case !tc.known && (ok || got.Var.UMax != uint64(1)<<(8*tc.size)-1):
			t.Errorf("read %d+%d = %v, want an unknown %d-byte value", tc.off, tc.size, got, tc.size)
		}
	}

	if err := s.write(10, -16, 8, unknownScalar(), false); err != nil {
		t.Fatal(err)
	}
	got, err := s.read(10, -16, 2)
	if err != nil {
		t.Fatal(err)
	}
	if got.Type != Scalar || !got.Var.Contains(0xffff) || got.Var.Contains(0x10000) {
		t.Errorf("narrow read of unknown scalar = %v, want a 16-bit scalar", got)
	}
}

func TestStackPartialOverwrite(t *testing.T) {
	s := newStack(64, false)
	if err := s.write(10, -8, 8, newPtr(PtrToCtx, 0), false); err != nil {
		t.Fatal(err)
	}
	if err := s.write(10, -4, 1, unknownScalar(), false); err != nil {
		t.Fatal(err)
	}
	got, err := s.read(10, -8, 8)
	if err != nil {
		t.Fatal(err)
	}
	if got.Type != Scalar {
		t.Errorf("read after partial overwrite = %v, want a scalar", got)
	}
}

func TestStackPartialOverwriteKeepsZero(t *testing.T) {
	s := newStack(64, false)
	if err := s.write(10, -8, 8, constScalar(0), true); err != nil {
		t.Fatal(err)
	}
	if err := s.write(10, -8, 1, unknownScalar(), false); err != nil {
		t.Fatal(err)
	}
	got, err := s.read(10, -7, 7)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := got.Var.IsConst(); !ok || v != 0 {
		t.Errorf("untouched zero bytes read as %v, want const 0", got)
	}
	got, err = s.read(10, -8, 8)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got.Var.IsConst(); ok {
		t.Errorf("overwritten byte still reads as a constant: %v", got)
	}
}

func TestStackUninitRead(t *testing.T) {
	s := newStack(64, false)
	if err := s.write(10, -8, 4, unknownScalar(), false); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name      string
		off, size int
		msg       string
	}{
		{"never written", -16, 8, "invalid read from stack off -16+0 size 8"},
		{"second half unwritten", -8, 8, "invalid read from stack off -8+4 size 8"},
		{"slot above", -4, 4, "invalid read from stack off -4+0 size 4"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.read(10, tc.off, tc.size)
			if err == nil {
				t.Fatal("read succeeded")
			}
			e := asError(t, err)
			if e.Msg != tc.msg || e.Kind != KindUninit || e.Insn != -1 {
				t.Errorf("error = %+v, want msg %q kind uninit", e, tc.msg)
			}
		})
	}
	if _, err := s.read(10, -8, 4); err != nil {
		t.Errorf("read of written bytes: %v", err)
	}
}

func TestStackZeroTracking(t *testing.T) {
	s := newStack(64, false)
	if err := s.write(10, -8, 4, constScalar(0), true); err != nil {
		t.Fatal(err)
	}
	if err := s.write(10, -4, 4, unknownScalar(), false); err != nil {
		t.Fatal(err)
	}
	got, err := s.read(10, -8, 4)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := got.Var.IsConst(); !ok || v != 0 {
		t.Errorf("zero bytes read as %v", got)
	}
	got, err = s.read(10, -8, 8)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got.Var.IsConst(); ok {
		t.Errorf("mixed zero and misc read as constant %v", got)
	}
	if err := s.write(10, -16, 8, constScalar(0), true); err != nil {
		t.Fatal(err)
	}
	got, err = s.read(10, -12, 4)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := got.Var.IsConst(); !ok || v != 0 {
		t.Errorf("narrow read of spilled zero = %v", got)
	}
}

func TestStackPointerErrors(t *testing.T) {
	s := newStack(64, false)
	ptr := newPtr(PtrToCtx, 0)
	for _, tc := range []struct{ off, size int }{{-8, 4}, {-12, 8}, {-8, 1}} {
		err := s.write(10, tc.off, tc.size, ptr, false)
		if err == nil {
			t.Fatalf("pointer write %d+%d accepted", tc.off, tc.size)
		}
		if e := asError(t, err); e.Msg != "invalid size of register spill" {
			t.Errorf("msg = %q", e.Msg)
		}
	}
	if err := s.write(10, -8, 8, ptr, false); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ off, size int }{{-8, 4}, {-4, 4}, {-8, 1}} {
		_, err := s.read(10, tc.off, tc.size)
		if err == nil {
			t.Fatalf("narrow read %d+%d of a pointer accepted", tc.off, tc.size)
		}
		if e := asError(t, err); e.Msg != "invalid size of register fill" {
			t.Errorf("msg = %q", e.Msg)
		}
	}
	if err := s.write(10, -16, 8, notInit(), false); err == nil {
		t.Error("write of an uninitialised register accepted")
	}
}

func TestStackBounds(t *testing.T) {
	tests := []struct {
		name      string
		off, size int
		ok        bool
	}{
		{"lowest slot", -512, 8, true},
		{"too deep", -516, 8, false},
		{"partly too deep", -513, 4, false},
		{"fp", 0, 8, false},
		{"crosses fp", -4, 8, false},
		{"positive", 8, 4, false},
		{"zero size", -8, 0, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newStack(512, false)
			werr := s.write(3, tc.off, tc.size, unknownScalar(), false)
			_, rerr := s.read(3, tc.off, tc.size)
			if tc.ok {
				if werr != nil {
					t.Errorf("write: %v", werr)
				}
				return
			}
			if werr == nil || rerr == nil {
				t.Fatalf("write err %v, read err %v: want both", werr, rerr)
			}
			want := fmt.Sprintf("off=%d size=%d", tc.off, tc.size)
			if e := asError(t, werr); e.Kind != KindMemAccess || e.Msg != "invalid write to stack R3 "+want {
				t.Errorf("write error = %+v", e)
			}
			if e := asError(t, rerr); e.Msg != "invalid read from stack R3 "+want {
				t.Errorf("read error = %+v", e)
			}
		})
	}
}

func TestStackStrictAlignment(t *testing.T) {
	strict := newStack(64, true)
	if err := strict.write(10, -6, 4, unknownScalar(), false); err == nil {
		t.Error("strict stack accepted an unaligned write")
	}
	loose := newStack(64, false)
	if err := loose.write(10, -6, 4, unknownScalar(), false); err != nil {
		t.Errorf("loose stack rejected an unaligned write: %v", err)
	}
	if _, err := loose.read(10, -6, 4); err != nil {
		t.Errorf("loose unaligned read: %v", err)
	}
}

func TestStackDepth(t *testing.T) {
	s := newStack(512, false)
	if s.depth() != 0 {
		t.Errorf("empty depth = %d", s.depth())
	}
	_ = s.write(10, -8, 8, unknownScalar(), false)
	_ = s.write(10, -100, 4, unknownScalar(), false)
	_ = s.write(10, -40, 8, unknownScalar(), false)
	if s.depth() != 100 {
		t.Errorf("depth = %d, want 100", s.depth())
	}
}

func TestStackCloneIndependent(t *testing.T) {
	s := newStack(64, false)
	_ = s.write(10, -8, 8, constScalar(1), false)
	c := s.clone()
	_ = c.write(10, -8, 8, constScalar(2), false)
	_ = c.write(10, -16, 8, unknownScalar(), false)
	if s.depth() != 8 {
		t.Errorf("original depth = %d", s.depth())
	}
	got, err := s.read(10, -8, 8)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := got.Var.IsConst(); v != 1 {
		t.Errorf("original changed through the clone: %v", got)
	}
	if _, err := s.read(10, -16, 8); err == nil {
		t.Error("write to the clone appeared in the original")
	}
}

func TestStackNarrowSpill(t *testing.T) {
	v := regState{Type: Scalar, Var: sizedUnknown(2), ID: 7}
	s := newStack(64, false)
	s.opts = stackOpts{narrowSpill: true, wideFill: true}
	if err := s.write(10, -8, 4, v, false); err != nil {
		t.Fatal(err)
	}
	got, err := s.read(10, -8, 4)
	if err != nil || got.ID != 7 || got.Var != v.Var {
		t.Fatalf("same-size fill = %v (id %d), %v; want the spilled value with its ID", got, got.ID, err)
	}
	// Reading the whole slot reaches bytes that were never written.
	if _, err := s.read(10, -8, 8); err == nil {
		t.Error("an 8-byte read of a 4-byte spill succeeded")
	}
	if got, err := s.read(10, -8, 2); err != nil || got.ID != 7 {
		t.Errorf("fill of a part that fits = %v (id %d), %v", got, got.ID, err)
	}
	// A value that does not fit the store loses its ID.
	wide := regState{Type: Scalar, Var: sizedUnknown(4), ID: 9}
	if err := s.write(10, -16, 2, wide, false); err != nil {
		t.Fatal(err)
	}
	if got, err := s.read(10, -16, 2); err != nil || got.ID != 0 || got.Var.UMax != 0xffff {
		t.Errorf("fill of a truncated spill = %v (id %d), %v", got, got.ID, err)
	}
	// Old kernels keep only constants.
	old := newStack(64, false)
	old.opts = stackOpts{constSpill: true}
	if err := old.write(10, -8, 4, v, false); err != nil {
		t.Fatal(err)
	}
	if got, _ := old.read(10, -8, 4); got.ID != 0 {
		t.Errorf("a kernel without narrow spills kept an ID: %v", got)
	}
	// Only a spill of zero has known zero bytes, as in the kernel: the zero
	// high bytes of another constant are not known.
	c := newStack(64, false)
	if err := c.write(10, -8, 8, constScalar(0xff), false); err != nil {
		t.Fatal(err)
	}
	if c.byteZeroKnown(7) || c.byteZeroKnown(1) {
		t.Error("a byte of a nonzero spill is reported as zero")
	}
	if err := c.write(10, -16, 8, constScalar(0), false); err != nil {
		t.Fatal(err)
	}
	if !c.byteZeroKnown(9) || !c.byteZeroKnown(15) {
		t.Error("a byte of a zero spill is not known")
	}
}

// TestPrivateStack checks that a tracing program's functions with large
// stacks get one of their own from Linux 6.13, outside the combined limit.
func TestPrivateStack(t *testing.T) {
	// Main and its callee each use 320 bytes: 640 together.
	insns := build(t, func(a *ebpf.Assembler) {
		a.Emit(ebpf.StDW(r10, -320, 0), ebpf.CallRel(2), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
			ebpf.StDW(r10, -320, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	})
	for _, tc := range []struct {
		typ   progs.Type
		minor uint16
		ok    bool
	}{
		{progs.TypeKprobe, 12, false},
		{progs.TypeKprobe, 13, true},
		{progs.TypeSocketFilter, 13, false},
	} {
		_, err := Verify(&Program{Instructions: insns, Type: tc.typ, GPL: true},
			WithKernel(bpf.KernelVersion{Major: 6, Minor: tc.minor}))
		if tc.ok != (err == nil) {
			t.Errorf("%v on 6.%d: got %v", tc.typ, tc.minor, err)
		}
		if !tc.ok && (err == nil || !strings.Contains(err.Error(), "combined stack size")) {
			t.Errorf("%v on 6.%d: got %v, want the combined stack limit", tc.typ, tc.minor, err)
		}
	}
}
