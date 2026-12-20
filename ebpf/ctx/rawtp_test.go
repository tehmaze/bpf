package ctx

import (
	"errors"
	"testing"
)

func TestRawTracepointLoad(t *testing.T) {
	r := NewRawTracepoint(0x1122334455667788, 2, 3)
	r.SetArg(11, 0xaa)
	r.SetArg(12, 1) // out of range: ignored
	r.SetArg(-1, 1)
	for _, tc := range []struct {
		off, size uint32
		want      uint64
	}{
		{0, 8, 0x1122334455667788},
		{0, 4, 0x55667788},
		{4, 4, 0x11223344},
		{1, 1, 0x77},
		{8, 8, 2},
		{16, 2, 3},
		{24, 8, 0},
		{88, 8, 0xaa},
	} {
		v, err := r.Load(tc.off, tc.size)
		if err != nil || v.V != tc.want || v.Kind != KindScalar {
			t.Errorf("Load(%d, %d) = %+v, %v; want %#x", tc.off, tc.size, v, err, tc.want)
		}
	}
	if r.Arg(2) != 3 || r.Arg(11) != 0xaa || r.Arg(12) != 0 || r.Arg(-1) != 0 {
		t.Error("Arg disagrees with the arguments")
	}
	if _, err := r.Load(96, 8); !errors.Is(err, ErrAccess) {
		t.Errorf("load past the arguments: %v", err)
	}
	if err := r.Store(0, 8, 1); !errors.Is(err, ErrAccess) {
		t.Errorf("Store = %v, want ErrAccess", err)
	}
	if p, w := r.Packet(); p != nil || w {
		t.Error("raw tracepoint has a packet")
	}
	if r.Layout() != rawTracepointLayout {
		t.Error("layout is not the shared one")
	}
}

func TestNewRawTracepointPanicsOnTooManyArguments(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("NewRawTracepoint(13 arguments) did not panic")
		}
	}()
	NewRawTracepoint(make([]uint64, 13)...)
}
