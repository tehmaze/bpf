package ebpf

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf/ctx"
)

func TestKfuncSockDestroy(t *testing.T) {
	const addr = 0xffff888000002000
	tests := []struct {
		name  string
		r1    uint64
		proto uint32
		want  int64
		hit   bool
	}{
		{"tcp", addr, ctx.ProtoTCP, 0, true},
		{"udp", addr, ctx.ProtoUDP, 0, true},
		{"protocol without diag_destroy", addr, 1, -eNOTSUP, false},
		{"unknown pointer", addr + 8, ctx.ProtoTCP, -eINVAL, false},
		{"NULL", 0, ctx.ProtoTCP, -eINVAL, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sk := &ctx.Socket{Protocol: tc.proto, Addr: addr}
			m := newMachine()
			m.env = &ctx.Env{Sockets: []*ctx.Socket{sk}}
			c := &m.call
			c.reset()
			c.R1 = tc.r1
			got, err := kfuncSockDestroy(c)
			if err != nil {
				t.Fatal(err)
			}
			if int64(got) != tc.want {
				t.Errorf("result = %d, want %d", int64(got), tc.want)
			}
			if sk.Destroyed() != tc.hit {
				t.Errorf("Destroyed = %v, want %v", sk.Destroyed(), tc.hit)
			}
		})
	}
}

func TestSockDestroyHasPrototype(t *testing.T) {
	if !DefaultKfuncs().Has("bpf_sock_destroy") {
		t.Error("bpf_sock_destroy is not in DefaultKfuncs")
	}
	if p, ok := KfuncPrototype("bpf_sock_destroy"); !ok || p.Flags&KfuncTrustedArgs == 0 {
		t.Errorf("prototype = %+v, %v", p, ok)
	}
}
