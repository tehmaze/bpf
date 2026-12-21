package ctx_test

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/progs"
)

func TestSKBRoomEdges(t *testing.T) {
	for _, tc := range []struct {
		name   string
		insert bool
		off, n int
		want   string
	}{
		{"insert in the middle", true, 2, 2, "ab\x00\x00cd"},
		{"insert at the end", true, 4, 2, "abcd\x00\x00"},
		{"insert past the end", true, 99, 2, "abcd\x00\x00"},
		{"insert at a negative offset", true, -5, 1, "\x00abcd"},
		{"insert nothing", true, 1, 0, "abcd"},
		{"insert a negative length", true, 1, -3, "abcd"},
		{"remove in the middle", false, 1, 2, "ad"},
		{"remove up to the end", false, 2, 2, "ab"},
		{"remove past the end", false, 2, 99, "ab"},
		{"remove from past the end", false, 99, 2, "abcd"},
		{"remove at a negative offset", false, -5, 2, "cd"},
		{"remove nothing", false, 1, 0, "abcd"},
		{"remove a negative length", false, 1, -1, "abcd"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := ctx.NewSKB(progs.TypeSchedCLS, []byte("abcd"))
			if tc.insert {
				s.InsertRoom(tc.off, tc.n)
			} else {
				s.RemoveRoom(tc.off, tc.n)
			}
			if got, _ := s.Packet(); string(got) != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
