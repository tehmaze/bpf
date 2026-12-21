package ctx

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf"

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
