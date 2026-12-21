package ebpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/progs"
)

const (
	sockNull   = ^uint64(0) // result of a program for a NULL pointer
	curNetNS   = int32(-1)  // BPF_F_CURRENT_NETNS
	kernelAddr = 0xffff888000002000
)

func v4Tuple(src string, sport uint16, dst string, dport uint16) []byte {
	b := make([]byte, 12)
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(b, s[:])
	copy(b[4:], d[:])
	binary.BigEndian.PutUint16(b[8:], sport)
	binary.BigEndian.PutUint16(b[10:], dport)
	return b
}

func v6Tuple(src string, sport uint16, dst string, dport uint16) []byte {
	b := make([]byte, 36)
	s, d := netip.MustParseAddr(src).As16(), netip.MustParseAddr(dst).As16()
	copy(b, s[:])
	copy(b[16:], d[:])
	binary.BigEndian.PutUint16(b[32:], sport)
	binary.BigEndian.PutUint16(b[34:], dport)
	return b
}

// storeTuple writes tuple to fp-48 and leaves r2 pointing at it.
func storeTuple(tuple []byte) []Instruction {
	var out []Instruction
	for i := 0; i+4 <= len(tuple); i += 4 {
		out = append(out, st(SizeW, R10, int16(-48+i), int32(binary.LittleEndian.Uint32(tuple[i:]))))
	}
	return append(out, movX(R2, R10), alu64K(ALUAdd, R2, -48))
}

// lookupArgs are the arguments of a lookup helper after the context.
type lookupArgs struct {
	tuple []byte
	size  int32
	netns int32
	flags int32
}

func tcpArgs(tuple []byte) lookupArgs {
	return lookupArgs{tuple: tuple, size: int32(len(tuple)), netns: curNetNS}
}

// lookup calls helper with args and leaves the result in r0 (r6 holds the
// context, which these tests do not need: it is any scalar).
func lookup(helper int32, a lookupArgs) []Instruction {
	return prog(
		storeTuple(append(a.tuple, make([]byte, 48-len(a.tuple))...)),
		movK(R1, 0),
		movK(R3, a.size),
		movK(R4, a.netns),
		movK(R5, a.flags),
		callH(helper),
	)
}

// orNull ends the program with the 4-byte field at off of the socket in r0,
// or sockNull when r0 is NULL.
func field(sz Size, off int16) []Instruction {
	return prog(
		jmpK(JumpNE, R0, 0, 2),
		movK(R0, -1),
		exit(),
		ldx(sz, R0, R0, off),
		exit(),
	)
}

func runSock(t *testing.T, insns []Instruction, socks ...*ctx.Socket) uint64 {
	t.Helper()
	return runWith(t, insns, ctx.NewRawTracepoint(), &ctx.Env{Sockets: socks})
}

func tcpSock(local string, lport uint16, remote string, rport uint16, state uint32) *ctx.Socket {
	s := &ctx.Socket{
		Family: ctx.AFInet, Type: ctx.SockStream, Protocol: ctx.ProtoTCP,
		LocalIP: netip.MustParseAddr(local), LocalPort: lport,
		RemotePort: rport, State: state, Addr: kernelAddr,
	}
	if remote != "" {
		s.RemoteIP = netip.MustParseAddr(remote)
	}
	return s
}

func udpSock(local string, lport uint16, remote string, rport uint16) *ctx.Socket {
	s := tcpSock(local, lport, remote, rport, ctx.TCPClose)
	s.Type, s.Protocol = ctx.SockDgram, ctx.ProtoUDP
	if remote != "" {
		s.State = ctx.TCPEstablished
	}
	return s
}

func TestSockLookupFields(t *testing.T) {
	est := tcpSock("127.0.0.1", 8080, "10.0.0.2", 40000, ctx.TCPEstablished)
	est.Mark, est.Priority, est.BoundDev, est.RxQueueMapping = 0x11, 7, 3, -1
	tuple := tcpArgs(v4Tuple("10.0.0.2", 40000, "127.0.0.1", 8080))
	le := binary.LittleEndian
	for _, tc := range []struct {
		name string
		off  int16
		size Size
		want uint64
	}{
		{"bound_dev_if", 0, SizeW, 3},
		{"family", 4, SizeW, 2},
		{"type", 8, SizeW, 1},
		{"protocol", 12, SizeW, 6},
		{"mark", 16, SizeW, 0x11},
		{"priority", 20, SizeW, 7},
		{"src_ip4 in network order", 24, SizeW, uint64(le.Uint32([]byte{127, 0, 0, 1}))},
		{"src_ip4 first byte", 24, SizeB, 127},
		{"src_ip6 is zero for IPv4", 28, SizeW, 0},
		{"src_port in host order", 44, SizeW, 8080},
		{"dst_port in network order", 48, SizeH, uint64(le.Uint16([]byte{0x9c, 0x40}))},
		{"dst_port as a word", 48, SizeW, uint64(le.Uint16([]byte{0x9c, 0x40}))},
		{"dst_port padding", 50, SizeH, 0},
		{"dst_ip4", 52, SizeW, uint64(le.Uint32([]byte{10, 0, 0, 2}))},
		{"state", 72, SizeW, 1},
		{"rx_queue_mapping", 76, SizeW, 0xffffffff},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := runSock(t, prog(lookup(HelperSkLookupTCP, tuple), field(tc.size, tc.off)), est)
			if got != tc.want {
				t.Errorf("got %#x, want %#x", got, tc.want)
			}
		})
	}
}

func TestSockLookupIPv6Fields(t *testing.T) {
	s := &ctx.Socket{
		Family: ctx.AFInet6, Type: ctx.SockStream, Protocol: ctx.ProtoTCP, State: ctx.TCPEstablished,
		LocalIP: netip.MustParseAddr("fd00::1"), LocalPort: 443,
		RemoteIP: netip.MustParseAddr("fd00::2"), RemotePort: 5000,
	}
	tuple := tcpArgs(v6Tuple("fd00::2", 5000, "fd00::1", 443))
	for _, tc := range []struct {
		name string
		off  int16
		want uint64
	}{
		{"family", 4, 10},
		{"src_ip4", 24, 0},
		{"src_ip6[0]", 28, uint64(binary.LittleEndian.Uint32([]byte{0xfd, 0, 0, 0}))},
		{"src_ip6[3]", 40, uint64(binary.LittleEndian.Uint32([]byte{0, 0, 0, 1}))},
		{"dst_ip6[3]", 68, uint64(binary.LittleEndian.Uint32([]byte{0, 0, 0, 2}))},
		{"src_port", 44, 443},
	} {
		if got := runSock(t, prog(lookup(HelperSkLookupTCP, tuple), field(SizeW, tc.off)), s); got != tc.want {
			t.Errorf("%s: %#x, want %#x", tc.name, got, tc.want)
		}
	}
}

func TestSockLookupMatching(t *testing.T) {
	client := tcpSock("127.0.0.1", 40000, "127.0.0.1", 8080, ctx.TCPEstablished)
	server := tcpSock("127.0.0.1", 8080, "127.0.0.1", 40000, ctx.TCPEstablished)
	listener := tcpSock("127.0.0.1", 8080, "", 0, ctx.TCPListen)
	wild := tcpSock("0.0.0.0", 8080, "", 0, ctx.TCPListen)
	wild.Mark = 99
	udpAny := udpSock("0.0.0.0", 53, "", 0)
	udpAny.Mark = 1
	udpExact := udpSock("10.0.0.1", 53, "", 0)
	udpExact.Mark = 2
	udpConn := udpSock("10.0.0.1", 53, "10.0.0.9", 4000)
	udpConn.Mark = 3
	dual := &ctx.Socket{Family: ctx.AFInet6, Type: ctx.SockStream, Protocol: ctx.ProtoTCP, State: ctx.TCPListen, LocalPort: 9000, Mark: 5}
	dual6only := &ctx.Socket{Family: ctx.AFInet6, Type: ctx.SockStream, Protocol: ctx.ProtoTCP, State: ctx.TCPListen, LocalPort: 9000, Mark: 6, V6Only: true}
	all := []*ctx.Socket{client, server, listener, wild, udpAny, udpExact, udpConn, dual}

	mark := func(helper int32, a lookupArgs, socks ...*ctx.Socket) uint64 {
		return runSock(t, prog(lookup(helper, a), field(SizeW, 16)), socks...)
	}
	for _, tc := range []struct {
		name   string
		helper int32
		args   lookupArgs
		want   uint64
		socks  []*ctx.Socket
	}{
		{"established beats listener (server side)", HelperSkLookupTCP, tcpArgs(v4Tuple("127.0.0.1", 40000, "127.0.0.1", 8080)), 0, nil},
		{"listener by exact address", HelperSkLookupTCP, tcpArgs(v4Tuple("1.2.3.4", 5, "127.0.0.1", 8080)), 0, nil},
		{"wildcard listener", HelperSkLookupTCP, tcpArgs(v4Tuple("1.2.3.4", 5, "192.168.1.1", 8080)), 99, nil},
		{"no listener on the port", HelperSkLookupTCP, tcpArgs(v4Tuple("1.2.3.4", 5, "127.0.0.1", 8081)), sockNull, nil},
		{"wrong remote port goes to the listener", HelperSkLookupTCP, tcpArgs(v4Tuple("127.0.0.1", 40001, "127.0.0.1", 8080)), 0, nil},
		{"IPv6 tuple does not find IPv4 sockets", HelperSkLookupTCP, tcpArgs(v6Tuple("::1", 1, "::1", 8080)), sockNull, nil},
		{"dual-stack listener takes IPv4", HelperSkLookupTCP, tcpArgs(v4Tuple("1.2.3.4", 5, "127.0.0.1", 9000)), 5, nil},
		{"V6Only listener does not", HelperSkLookupTCP, tcpArgs(v4Tuple("1.2.3.4", 5, "127.0.0.1", 9000)), sockNull, []*ctx.Socket{dual6only}},
		{"dual-stack listener takes IPv6", HelperSkLookupTCP, tcpArgs(v6Tuple("::1", 5, "::1", 9000)), 5, nil},
		{"udp: wildcard", HelperSkLookupUDP, tcpArgs(v4Tuple("7.7.7.7", 1, "10.9.9.9", 53)), 1, nil},
		{"udp: exact address", HelperSkLookupUDP, tcpArgs(v4Tuple("7.7.7.7", 1, "10.0.0.1", 53)), 2, nil},
		{"udp: connected peer", HelperSkLookupUDP, tcpArgs(v4Tuple("10.0.0.9", 4000, "10.0.0.1", 53)), 3, nil},
		{"udp: other peer is not the connected one", HelperSkLookupUDP, tcpArgs(v4Tuple("10.0.0.9", 4001, "10.0.0.1", 53)), 2, nil},
		{"udp lookup does not find tcp", HelperSkLookupUDP, tcpArgs(v4Tuple("1.2.3.4", 5, "127.0.0.1", 8080)), sockNull, nil},
		{"tcp lookup does not find udp", HelperSkLookupTCP, tcpArgs(v4Tuple("1.2.3.4", 5, "10.0.0.1", 53)), sockNull, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			socks := tc.socks
			if socks == nil {
				socks = all
			}
			if got := mark(tc.helper, tc.args, socks...); got != tc.want {
				t.Errorf("mark %#x, want %#x", got, tc.want)
			}
		})
	}
	t.Run("empty table", func(t *testing.T) {
		if got := mark(HelperSkLookupTCP, tcpArgs(v4Tuple("1.2.3.4", 5, "127.0.0.1", 8080))); got != sockNull {
			t.Errorf("got %#x, want NULL", got)
		}
	})
	t.Run("established socket answers its own tuple, not the reversed", func(t *testing.T) {
		// The client socket is local 40000, remote 8080: the tuple has the
		// packet's source (the peer) first.
		a := runSock(t, prog(lookup(HelperSkLookupTCP, tcpArgs(v4Tuple("127.0.0.1", 8080, "127.0.0.1", 40000))), field(SizeW, 44)), client, server)
		if a != 40000 {
			t.Errorf("src_port %d, want 40000", a)
		}
	})
}

func TestSockLookupRejectedArguments(t *testing.T) {
	l := tcpSock("127.0.0.1", 8080, "", 0, ctx.TCPListen)
	good := v4Tuple("1.2.3.4", 5, "127.0.0.1", 8080)
	peer := tcpSock("127.0.0.1", 8080, "", 0, ctx.TCPListen)
	peer.NetNS = 7
	for _, tc := range []struct {
		name  string
		args  lookupArgs
		socks []*ctx.Socket
		found bool
	}{
		{"ipv4 size", tcpArgs(good), nil, true},
		{"size 8", lookupArgs{tuple: good, size: 8, netns: curNetNS}, nil, false},
		{"size 16", lookupArgs{tuple: good, size: 16, netns: curNetNS}, nil, false},
		{"size 36 reads an IPv6 tuple", lookupArgs{tuple: good, size: 36, netns: curNetNS}, nil, false},
		{"size 40", lookupArgs{tuple: good, size: 40, netns: curNetNS}, nil, false},
		{"flags 1", lookupArgs{tuple: good, size: 12, netns: curNetNS, flags: 1}, nil, false},
		{"other low-bit-31 netns is current", lookupArgs{tuple: good, size: 12, netns: -5}, nil, true},
		{"netns 0", lookupArgs{tuple: good, size: 12, netns: 0}, nil, false},
		{"netns 7 finds the peer's socket", lookupArgs{tuple: good, size: 12, netns: 7}, []*ctx.Socket{peer}, true},
		{"netns 7 skips the current one", lookupArgs{tuple: good, size: 12, netns: 7}, []*ctx.Socket{l}, false},
		{"current netns skips the peer's socket", tcpArgs(good), []*ctx.Socket{peer}, false},
		{"netns 8", lookupArgs{tuple: good, size: 12, netns: 8}, []*ctx.Socket{peer}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			socks := tc.socks
			if socks == nil {
				socks = []*ctx.Socket{l}
			}
			got := runSock(t, prog(lookup(HelperSkLookupTCP, tc.args), field(SizeW, 72)), socks...)
			if found := got != sockNull; found != tc.found {
				t.Errorf("found %v (%#x), want %v", found, got, tc.found)
			}
		})
	}
	// 1<<31 has bit 31 set in its low word, which makes it the current
	// namespace; 1<<32 has no bit set there and is above INT_MAX.
	for _, tc := range []struct {
		netns uint64
		found bool
	}{{1 << 31, true}, {1 << 32, false}, {1<<32 | 7, false}} {
		insns := prog(
			storeTuple(append(bytes.Clone(good), make([]byte, 36)...)),
			movK(R1, 0), movK(R3, 12), ld64(R4, tc.netns), movK(R5, 0),
			callH(HelperSkLookupTCP), field(SizeW, 72),
		)
		if got := runSock(t, insns, l); (got != sockNull) != tc.found {
			t.Errorf("netns %#x: found %v, want %v", tc.netns, got != sockNull, tc.found)
		}
	}
}

func TestSockRequestAndTimeWait(t *testing.T) {
	listener := tcpSock("0.0.0.0", 8080, "", 0, ctx.TCPListen)
	req := tcpSock("127.0.0.1", 8080, "9.9.9.9", 1111, ctx.TCPNewSynRecv)
	tw := tcpSock("127.0.0.1", 8080, "9.9.9.8", 2222, ctx.TCPTimeWait)
	reqTuple := tcpArgs(v4Tuple("9.9.9.9", 1111, "127.0.0.1", 8080))
	twTuple := tcpArgs(v4Tuple("9.9.9.8", 2222, "127.0.0.1", 8080))
	for _, tc := range []struct {
		name   string
		helper int32
		args   lookupArgs
		want   uint64
	}{
		{"sk_lookup_tcp of a request socket gives the listener", HelperSkLookupTCP, reqTuple, 10},
		{"skc_lookup_tcp of a request socket gives it", HelperSkcLookupTCP, reqTuple, 12},
		{"sk_lookup_tcp of a time-wait socket is NULL", HelperSkLookupTCP, twTuple, sockNull},
		{"skc_lookup_tcp of a time-wait socket gives it", HelperSkcLookupTCP, twTuple, 6},
	} {
		got := runSock(t, prog(lookup(tc.helper, tc.args), field(SizeW, 72)), listener, req, tw)
		if got != tc.want {
			t.Errorf("%s: state %#x, want %#x", tc.name, got, tc.want)
		}
	}
}

// chain calls helper on the pointer in r0 (NULL stays NULL) and ends with
// the field at off of the result, or sockNull for NULL.
func chain(helper int32, sz Size, off int16) []Instruction {
	return prog(
		jmpK(JumpEQ, R0, 0, 2),
		movX(R1, R0),
		callH(helper),
		field(sz, off),
	)
}

func TestSockConversions(t *testing.T) {
	listener := tcpSock("0.0.0.0", 8080, "", 0, ctx.TCPListen)
	est := tcpSock("127.0.0.1", 8080, "9.9.9.9", 1, ctx.TCPEstablished)
	est.TCP = ctx.TCPInfo{SndCwnd: 10, SrttUs: 11, RttMin: 12, SndSsthresh: 13, RcvNxt: 14, SndNxt: 15, SndUna: 16,
		MssCache: 17, EcnFlags: 18, RateDelivered: 19, RateIntervalUs: 20, PacketsOut: 21, RetransOut: 22,
		TotalRetrans: 23, SegsIn: 24, DataSegsIn: 25, SegsOut: 26, DataSegsOut: 27, LostOut: 28, SackedOut: 29,
		BytesReceived: 1 << 40, BytesAcked: 1<<41 + 5, DsackDups: 30, Delivered: 31, DeliveredCE: 32, IcskRetransmits: 33}
	req := tcpSock("127.0.0.1", 8080, "9.9.9.8", 2, ctx.TCPNewSynRecv)
	tw := tcpSock("127.0.0.1", 8080, "9.9.9.7", 3, ctx.TCPTimeWait)
	udp := udpSock("127.0.0.1", 53, "", 0)
	table := []*ctx.Socket{listener, est, req, tw, udp}
	estT := tcpArgs(v4Tuple("9.9.9.9", 1, "127.0.0.1", 8080))
	reqT := tcpArgs(v4Tuple("9.9.9.8", 2, "127.0.0.1", 8080))
	twT := tcpArgs(v4Tuple("9.9.9.7", 3, "127.0.0.1", 8080))
	udpT := tcpArgs(v4Tuple("9.9.9.9", 1, "127.0.0.1", 53))
	lstT := tcpArgs(v4Tuple("9.9.9.9", 99, "127.0.0.1", 8080))

	for i, want := range []uint64{10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29} {
		got := runSock(t, prog(lookup(HelperSkLookupTCP, estT), chain(HelperTCPSock, SizeW, int16(4*i))), table...)
		if got != want {
			t.Errorf("tcp_sock word %d: %d, want %d", i, got, want)
		}
	}
	for _, tc := range []struct {
		name string
		off  int16
		sz   Size
		want uint64
	}{
		{"bytes_received", 80, SizeDW, 1 << 40},
		{"bytes_acked", 88, SizeDW, 1<<41 + 5},
		{"dsack_dups", 96, SizeW, 30},
		{"delivered", 100, SizeW, 31},
		{"delivered_ce", 104, SizeW, 32},
		{"icsk_retransmits", 108, SizeW, 33},
	} {
		got := runSock(t, prog(lookup(HelperSkLookupTCP, estT), chain(HelperTCPSock, tc.sz, tc.off)), table...)
		if got != tc.want {
			t.Errorf("tcp_sock %s: %d, want %d", tc.name, got, tc.want)
		}
	}

	for _, tc := range []struct {
		name   string
		lookup int32
		args   lookupArgs
		helper int32
		off    int16 // field of the result; 72 is bpf_sock.state
		want   uint64
	}{
		{"fullsock of an established socket", HelperSkcLookupTCP, estT, HelperSkFullsock, 72, 1},
		{"fullsock of a request socket", HelperSkcLookupTCP, reqT, HelperSkFullsock, 72, sockNull},
		{"fullsock of a time-wait socket", HelperSkcLookupTCP, twT, HelperSkFullsock, 72, sockNull},
		{"fullsock of a listener", HelperSkcLookupTCP, lstT, HelperSkFullsock, 72, 10},
		{"tcp_sock of a request socket", HelperSkcLookupTCP, reqT, HelperTCPSock, 0, sockNull},
		{"tcp_sock of a udp socket", HelperSkLookupUDP, udpT, HelperTCPSock, 0, sockNull},
		{"tcp_sock of a listener", HelperSkcLookupTCP, lstT, HelperTCPSock, 0, 0},
		{"listener of a listener", HelperSkcLookupTCP, lstT, HelperGetListenerSock, 72, 10},
		{"listener of a request socket", HelperSkcLookupTCP, reqT, HelperGetListenerSock, 72, 10},
		{"listener of an established socket", HelperSkcLookupTCP, estT, HelperGetListenerSock, 72, sockNull},
		{"listener of a time-wait socket", HelperSkcLookupTCP, twT, HelperGetListenerSock, 72, sockNull},
		{"listener of a udp socket", HelperSkLookupUDP, udpT, HelperGetListenerSock, 72, sockNull},
		{"skc_to_tcp_sock of an established socket", HelperSkcLookupTCP, estT, HelperSkcToTCPSock, 0, kernelAddr},
		{"skc_to_tcp_sock of a request socket", HelperSkcLookupTCP, reqT, HelperSkcToTCPSock, 0, 0},
		{"skc_to_tcp_sock of a udp socket", HelperSkLookupUDP, udpT, HelperSkcToTCPSock, 0, 0},
	} {
		insns := prog(lookup(tc.lookup, tc.args), chain(tc.helper, SizeW, tc.off))
		if tc.helper == HelperSkcToTCPSock {
			// The result is a kernel pointer, which the program must not
			// load through here: return it.
			insns = prog(lookup(tc.lookup, tc.args), jmpK(JumpEQ, R0, 0, 2), movX(R1, R0), callH(tc.helper), exit())
		}
		got := runSock(t, insns, table...)
		if got != tc.want {
			t.Errorf("%s: %#x, want %#x", tc.name, got, tc.want)
		}
	}
}

func TestSockFullsockKeepsThePointer(t *testing.T) {
	est := tcpSock("127.0.0.1", 8080, "9.9.9.9", 1, ctx.TCPEstablished)
	insns := prog(
		lookup(HelperSkLookupTCP, tcpArgs(v4Tuple("9.9.9.9", 1, "127.0.0.1", 8080))),
		movX(R6, R0),
		movX(R1, R0),
		callH(HelperSkFullsock),
		jmpX(JumpEQ, R0, R6, 2),
		movK(R0, 0),
		exit(),
		movX(R1, R6),
		callH(HelperSkRelease),
		exit(),
	)
	if got := runSock(t, insns, est); got != 0 {
		t.Errorf("release returned %d (or the pointer changed)", got)
	}
}

func TestSockImagesAreReadOnly(t *testing.T) {
	l := tcpSock("127.0.0.1", 8080, "", 0, ctx.TCPListen)
	insns := prog(
		lookup(HelperSkLookupTCP, tcpArgs(v4Tuple("1.2.3.4", 5, "127.0.0.1", 8080))),
		jmpK(JumpEQ, R0, 0, 1),
		st(SizeW, R0, 16, 5),
		exit(),
	)
	vm, err := New(insns)
	if err != nil {
		t.Fatal(err)
	}
	_, err = vm.RunContext(ctx.NewRawTracepoint(), &ctx.Env{Sockets: []*ctx.Socket{l}})
	if !errors.Is(err, bpf.ErrOutOfBounds) {
		t.Errorf("store to a socket: %v, want ErrOutOfBounds", err)
	}
	if l.Mark != 0 {
		t.Error("the program changed the socket")
	}
}

func TestSockArgumentIsNotASocket(t *testing.T) {
	insns := prog(movX(R1, R10), callH(HelperSkFullsock), exit())
	vm, err := New(insns)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = vm.RunContext(ctx.NewRawTracepoint(), &ctx.Env{}); !errors.Is(err, bpf.ErrInvalidProgram) {
		t.Errorf("got %v, want ErrInvalidProgram", err)
	}
}

func TestSockHelperPrototypes(t *testing.T) {
	for _, id := range []int32{HelperSkLookupTCP, HelperSkLookupUDP, HelperSkcLookupTCP} {
		p, ok := HelperPrototype(id)
		if !ok || p.Ret != RetPtrToSocketOrNull {
			t.Errorf("helper %d: %+v, %v", id, p, ok)
		}
	}
}

func TestSockWorksInTCProgram(t *testing.T) {
	// A tc program finds the socket the same way.
	l := tcpSock("127.0.0.1", 8080, "", 0, ctx.TCPListen)
	insns := prog(lookup(HelperSkLookupTCP, tcpArgs(v4Tuple("1.2.3.4", 5, "127.0.0.1", 8080))), field(SizeW, 44))
	frame := make([]byte, 64)
	got := runWith(t, insns, ctx.NewSKB(progs.TypeSchedCLS, frame), &ctx.Env{Sockets: []*ctx.Socket{l}})
	if got != 8080 {
		t.Errorf("src_port %d, want 8080", got)
	}
}
