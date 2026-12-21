package ctx

import (
	"bytes"
	"testing"

	"github.com/tehmaze/bpf/ebpf/progs"
)

func TestSKBResizeTail(t *testing.T) {
	frame := bytes.Repeat([]byte{0xaa}, 40)
	for _, tc := range []struct {
		typ  progs.Type
		n    int
		want int
	}{
		{progs.TypeSchedCLS, 10, 10},
		{progs.TypeSchedCLS, 40, 40},
		{progs.TypeSchedCLS, 100, 100},
		{progs.TypeSocketFilter, 30, 30},
	} {
		s := NewSKB(tc.typ, frame)
		s.ResizeTail(tc.n)
		d := s.Data()
		if len(d) != tc.want {
			t.Fatalf("%v: data is %d bytes, want %d", tc.typ, len(d), tc.want)
		}
	}
	// Bytes cut off do not come back when the packet grows again.
	s := NewSKB(progs.TypeSchedCLS, frame)
	s.ResizeTail(10)
	s.ResizeTail(20)
	if d := s.Data(); !bytes.Equal(d[:10], frame[:10]) || !bytes.Equal(d[10:], make([]byte, 10)) {
		t.Errorf("regrown packet %x", d)
	}
}
