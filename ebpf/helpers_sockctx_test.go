package ebpf

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/progs"
)

func le32(a ...byte) int32 {
	return int32(uint32(a[0]) | uint32(a[1])<<8 | uint32(a[2])<<16 | uint32(a[3])<<24)
}

func runSockAddr(t *testing.T, s *ctx.SockAddr, env *ctx.Env, insns []Instruction) (uint64, error) {
	t.Helper()
	vm, err := New(insns)
	if err != nil {
		t.Fatal(err)
	}
	return vm.RunContext(s, env)
}

func TestSockAddrConnect4Rewrite(t *testing.T) {
	s, err := ctx.NewSockAddr(progs.AttachCgroupInet4Connect, nil, netip.MustParseAddrPort("10.0.0.1:80"))
	if err != nil {
		t.Fatal(err)
	}
	// Return user_port in r0 after replacing the address and the port.
	insns := prog(
		ldx(SizeW, R6, R1, 24),
		ldx(SizeW, R7, R1, 4),
		st(SizeW, R1, 4, le32(192, 168, 1, 9)),
		st(SizeW, R1, 24, 0x5000), // port 80 in network order
		stx(SizeW, R1, R6, 24),    // write the old port back
		movK(R0, 0),
		jmpK(JumpNE, R7, le32(10, 0, 0, 1), 1),
		movK(R0, 1),
		exit(),
	)
	// BPF_ST into the context needs 6.6, but the interpreter has no release.
	got, err := runSockAddr(t, s, nil, insns)
	if err != nil {
		t.Fatal(err)
	}
	if got != 1 {
		t.Errorf("the program read another address: r0 = %d", got)
	}
	if want := netip.MustParseAddrPort("192.168.1.9:80"); s.AddrPort() != want {
		t.Errorf("AddrPort = %v, want %v", s.AddrPort(), want)
	}
}

func TestSockAddrConnect6WideStore(t *testing.T) {
	s, err := ctx.NewSockAddr(progs.AttachCgroupInet6Connect, nil, netip.MustParseAddrPort("[2001:db8::1]:443"))
	if err != nil {
		t.Fatal(err)
	}
	insns := prog(
		ldx(SizeDW, R2, R1, 8), // first half of the address
		stx(SizeDW, R1, R2, 16),
		st(SizeW, R1, 8, 0),
		movK(R0, 1),
		exit(),
	)
	if _, err := runSockAddr(t, s, nil, insns); err != nil {
		t.Fatal(err)
	}
	// The first word is cleared and the second half is the old first half.
	if want := netip.MustParseAddr("::2001:db8:0:0"); s.AddrPort().Addr() != want {
		t.Errorf("address = %v, want %v", s.AddrPort().Addr(), want)
	}
	if s.AddrPort().Port() != 443 {
		t.Errorf("port = %d", s.AddrPort().Port())
	}
}

func TestSockAddrRefusals(t *testing.T) {
	for _, tc := range []struct {
		name string
		at   progs.AttachType
		prog []Instruction
	}{
		{"user_ip6 on an IPv4 hook", progs.AttachCgroupInet4Connect, prog(ldx(SizeW, R0, R1, 8), exit())},
		{"user_ip4 on an IPv6 hook", progs.AttachCgroupInet6Connect, prog(ldx(SizeW, R0, R1, 4), exit())},
		{"msg_src_ip4 outside sendmsg", progs.AttachCgroupInet4Connect, prog(ldx(SizeW, R0, R1, 40), exit())},
		{"store to user_family", progs.AttachCgroupInet4Connect, prog(st(SizeW, R1, 0, 2), movK(R0, 1), exit())},
		{"store to family", progs.AttachCgroupInet4Connect, prog(st(SizeW, R1, 28, 2), movK(R0, 1), exit())},
		{"store to sk", progs.AttachCgroupInet4Connect, prog(st(SizeDW, R1, 64, 0), movK(R0, 1), exit())},
		{"narrow user_port store", progs.AttachCgroupInet4Connect, prog(st(SizeH, R1, 24, 2), movK(R0, 1), exit())},
		{"narrow family load", progs.AttachCgroupInet4Connect, prog(ldx(SizeB, R0, R1, 28), exit())},
		{"msg_src_ip6 on sendmsg4", progs.AttachCgroupUDP4Sendmsg, prog(ldx(SizeW, R0, R1, 44), exit())},
		{"unix hook has no user_ip4", progs.AttachCgroupUnixConnect, prog(ldx(SizeW, R0, R1, 4), exit())},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := ctx.NewSockAddr(tc.at, nil, netip.MustParseAddrPort("10.0.0.1:80"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := runSockAddr(t, s, nil, tc.prog); !errors.Is(err, ctx.ErrAccess) {
				t.Errorf("error = %v, want ctx.ErrAccess", err)
			}
		})
	}
}

func TestSockAddrSendmsgSource(t *testing.T) {
	s, err := ctx.NewSockAddr(progs.AttachCgroupUDP4Sendmsg, nil, netip.MustParseAddrPort("10.0.0.1:53"))
	if err != nil {
		t.Fatal(err)
	}
	s.SetMsgSrc(netip.MustParseAddr("10.1.1.1"))
	insns := prog(
		ldx(SizeW, R2, R1, 40),
		st(SizeW, R1, 40, le32(10, 9, 9, 9)),
		movX(R0, R2),
		exit(),
	)
	got, err := runSockAddr(t, s, nil, insns)
	if err != nil {
		t.Fatal(err)
	}
	if want := uint64(uint32(le32(10, 1, 1, 1))); got != want {
		t.Errorf("msg_src_ip4 = %#x, want %#x", got, want)
	}
	if want := netip.MustParseAddr("10.9.9.9"); s.MsgSrc() != want {
		t.Errorf("MsgSrc = %v, want %v", s.MsgSrc(), want)
	}
}

func TestSockAddrSocket(t *testing.T) {
	sk := &ctx.Socket{Family: ctx.AFInet, Type: ctx.SockDgram, Protocol: ctx.ProtoUDP, Cookie: 0x1234, Mark: 5}
	s, err := ctx.NewSockAddr(progs.AttachCgroupUDP4Recvmsg, sk, netip.MustParseAddrPort("10.0.0.1:53"))
	if err != nil {
		t.Fatal(err)
	}
	// r0 = ctx->sk->mark, then add the type of the context and the cookie.
	insns := prog(
		movX(R6, R1),
		ldx(SizeDW, R2, R6, 64),
		ldx(SizeW, R7, R2, 16),
		ldx(SizeW, R8, R6, 32),
		movX(R1, R6),
		callH(HelperGetSocketCookie),
		alu64X(ALUAdd, R0, R7),
		alu64X(ALUAdd, R0, R8),
		exit(),
	)
	got, err := runSockAddr(t, s, nil, insns)
	if err != nil {
		t.Fatal(err)
	}
	if want := uint64(0x1234 + 5 + 2); got != want {
		t.Errorf("r0 = %#x, want %#x", got, want)
	}
}

func TestSockAddrWriteToSocketFails(t *testing.T) {
	s, _ := ctx.NewSockAddr(progs.AttachCgroupInet4Connect, nil, netip.MustParseAddrPort("10.0.0.1:80"))
	insns := prog(ldx(SizeDW, R2, R1, 64), movK(R3, 1), stx(SizeW, R2, R3, 16), movK(R0, 1), exit())
	if _, err := runSockAddr(t, s, nil, insns); err == nil {
		t.Error("a store through sk succeeded")
	}
}

func TestCgroupSockCreate(t *testing.T) {
	sk := &ctx.Socket{Family: ctx.AFInet6, Type: ctx.SockStream, Protocol: ctx.ProtoTCP, Mark: 3}
	c, err := ctx.NewCgroupSock(progs.AttachCgroupInetSockCreate, sk)
	if err != nil {
		t.Fatal(err)
	}
	insns := prog(
		ldx(SizeW, R2, R1, 16),
		alu64K(ALUAdd, R2, 10),
		stx(SizeW, R1, R2, 16),
		st(SizeW, R1, 20, 6),
		st(SizeW, R1, 0, 4),
		ldx(SizeW, R0, R1, 4), // family
		exit(),
	)
	vm, err := New(insns)
	if err != nil {
		t.Fatal(err)
	}
	got, err := vm.RunContext(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got != uint64(ctx.AFInet6) {
		t.Errorf("family = %d", got)
	}
	if c.Mark() != 13 || c.Priority() != 6 || c.BoundDev() != 4 {
		t.Errorf("mark %d priority %d bound_dev_if %d, want 13, 6, 4", c.Mark(), c.Priority(), c.BoundDev())
	}
	if sk.Mark != 3 {
		t.Errorf("the program changed the socket: mark %d", sk.Mark)
	}
}

func TestCgroupSockPostBind(t *testing.T) {
	sk := &ctx.Socket{Family: ctx.AFInet, Type: ctx.SockStream, Protocol: ctx.ProtoTCP,
		LocalIP: netip.MustParseAddr("10.1.2.3"), LocalPort: 8080}
	for _, tc := range []struct {
		name string
		at   progs.AttachType
		prog []Instruction
		want uint64
		err  bool
	}{
		{"src_port", progs.AttachCgroupInet4PostBind, prog(ldx(SizeW, R0, R1, 44), exit()), 8080, false},
		{"src_ip4", progs.AttachCgroupInet4PostBind, prog(ldx(SizeB, R0, R1, 24), exit()), 10, false},
		{"src_ip4 on the IPv6 hook", progs.AttachCgroupInet6PostBind, prog(ldx(SizeW, R0, R1, 24), exit()), 0, true},
		{"mark is not there", progs.AttachCgroupInet4PostBind, prog(ldx(SizeW, R0, R1, 16), exit()), 0, true},
		{"no stores", progs.AttachCgroupInet4PostBind, prog(st(SizeW, R1, 44, 1), movK(R0, 1), exit()), 0, true},
		{"src_port on create", progs.AttachCgroupInetSockCreate, prog(ldx(SizeW, R0, R1, 44), exit()), 0, true},
		{"no attach type is create", 0, prog(st(SizeW, R1, 16, 7), ldx(SizeW, R0, R1, 16), exit()), 7, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := ctx.NewCgroupSock(tc.at, sk)
			if err != nil {
				t.Fatal(err)
			}
			vm, err := New(tc.prog)
			if err != nil {
				t.Fatal(err)
			}
			got, err := vm.RunContext(c, nil)
			if tc.err {
				if !errors.Is(err, ctx.ErrAccess) {
					t.Errorf("error = %v, want ctx.ErrAccess", err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Errorf("got %d, %v; want %d", got, err, tc.want)
			}
		})
	}
}

func TestSkAssign(t *testing.T) {
	listener := tcpSock("127.0.0.1", 8080, "", 0, ctx.TCPListen)
	udp := udpSock("127.0.0.1", 53, "", 0)
	other := tcpSock("127.0.0.1", 9090, "", 0, ctx.TCPListen)
	other.NetNS = 7
	for _, tc := range []struct {
		name    string
		ingress bool
		flags   int32
		tuple   []byte
		proto   int32
		sk      *ctx.Socket
		want    uint64
	}{
		{"tcp listener", true, 0, v4Tuple("10.0.0.2", 40000, "127.0.0.1", 8080), 0, listener, 0},
		{"udp socket", true, 0, v4Tuple("10.0.0.2", 40000, "127.0.0.1", 53), 1, udp, 0},
		{"flags", true, 1, v4Tuple("10.0.0.2", 40000, "127.0.0.1", 8080), 0, listener, errnoOf(22)},
		{"not at ingress", false, 0, v4Tuple("10.0.0.2", 40000, "127.0.0.1", 8080), 0, listener, errnoOf(95)},
		{"flags before ingress", false, 1, v4Tuple("10.0.0.2", 40000, "127.0.0.1", 8080), 0, listener, errnoOf(22)},
		{"other namespace", true, 0, v4Tuple("10.0.0.2", 40000, "127.0.0.1", 9090), 0, other, errnoOf(101)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			helper := HelperSkLookupTCP
			if tc.proto == 1 {
				helper = HelperSkLookupUDP
			}
			netns := curNetNS
			if tc.sk.NetNS != 0 {
				netns = int32(tc.sk.NetNS)
			}
			a := tcpArgs(tc.tuple)
			a.netns = netns
			insns := prog(
				movX(R9, R1),
				lookup(helper, a),
				movX(R2, R0),
				movX(R1, R9),
				movK(R3, tc.flags),
				callH(HelperSkAssign),
				exit(),
			)
			// lookup() clobbers r1: the context is in r9 first.
			skb := tcSKB(metaFrame("10.0.0.2", "127.0.0.1", 40000, 80, 6))
			skb.AtIngress = tc.ingress
			socks := []*ctx.Socket{listener, udp, other}
			got := runWith(t, insns, skb, &ctx.Env{Sockets: socks})
			if got != tc.want {
				t.Errorf("sk_assign = %#x, want %#x", got, tc.want)
			}
			if wantSk := tc.want == 0; (skb.Assigned != nil) != wantSk {
				t.Errorf("Assigned = %v after a result of %#x", skb.Assigned, got)
			}
		})
	}
}
