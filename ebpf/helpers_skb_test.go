package ebpf

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// metaFrame is an Ethernet frame with an IPv4 header and a TCP header of the
// given addresses; the payload is n filler bytes.
func metaFrame(src, dst string, sport, dport uint16, n int) []byte {
	b := make([]byte, 14+20+20+n)
	binary.BigEndian.PutUint16(b[12:], 0x0800)
	ip := b[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(20+20+n))
	ip[8], ip[9] = 64, 6
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(ip[12:], s[:])
	copy(ip[16:], d[:])
	binary.BigEndian.PutUint16(ip[20:], sport)
	binary.BigEndian.PutUint16(ip[22:], dport)
	ip[32] = 5 << 4
	for i := range n {
		b[54+i] = byte(i + 1)
	}
	return b
}

var ctxToR1 = movX(R1, R6)

// callMeta runs a program that calls helper id after setup (which sets the
// arguments; r6 holds the context) and returns r0.
func callMeta(t *testing.T, c ctx.Context, env *ctx.Env, id int32, setup ...Instruction) uint64 {
	t.Helper()
	insns := prog(movX(R6, R1), setup, callH(id), exit())
	return runWith(t, insns, c, env)
}

func tcSKB(pkt []byte) *ctx.SKB { return ctx.NewSKB(progs.TypeSchedCLS, pkt) }

func errnoOf(n int) uint64 { return -uint64(n) }

func TestSkbPullData(t *testing.T) {
	pkt := metaFrame("10.0.0.1", "10.0.0.2", 1, 2, 6)
	for _, tc := range []struct {
		name string
		len  int32
		want uint64
	}{
		{"zero pulls the linear part", 0, 0},
		{"a header", 34, 0},
		{"the whole packet", int32(len(pkt)), 0},
		{"one byte too many", int32(len(pkt)) + 1, errnoOf(12)},
		{"a huge length", -1, errnoOf(12)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := callMeta(t, tcSKB(pkt), nil, HelperSkbPullData, ctxToR1, movK(R2, tc.len))
			if got != tc.want {
				t.Errorf("got %#x, want %#x", got, tc.want)
			}
		})
	}
	t.Run("socket filter data starts after the Ethernet header", func(t *testing.T) {
		s := ctx.NewSKB(progs.TypeSocketFilter, pkt)
		n := int32(len(pkt) - 14)
		if got := callMeta(t, s, nil, HelperSkbPullData, ctxToR1, movK(R2, n)); got != 0 {
			t.Errorf("whole data: %#x", got)
		}
		if got := callMeta(t, s, nil, HelperSkbPullData, ctxToR1, movK(R2, n+1)); got != errnoOf(12) {
			t.Errorf("one more: %#x", got)
		}
	})
}

func TestCsumUpdate(t *testing.T) {
	pkt := metaFrame("10.0.0.1", "10.0.0.2", 1, 2, 0)
	for _, tc := range []struct {
		name     string
		complete bool
		csum     uint32
		add      int32
		want     uint64
	}{
		{"no complete checksum", false, 0x1234, 1, errnoOf(524)},
		{"sum", true, 0x1234, 0x10, 0x1244},
		{"end-around carry", true, 0xffffffff, 2, 2},
		{"carry to zero", true, 0xfffffffe, 2, 1},
		{"zero", true, 0, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := tcSKB(pkt)
			s.CsumComplete, s.Csum = tc.complete, tc.csum
			got := callMeta(t, s, nil, HelperCsumUpdate, ctxToR1, movK(R2, tc.add))
			if got != tc.want {
				t.Errorf("got %#x, want %#x", got, tc.want)
			}
			if tc.complete && uint64(s.Csum) != tc.want {
				t.Errorf("skb->csum is %#x, want %#x", s.Csum, tc.want)
			}
		})
	}
}

func TestSkbChangeHead(t *testing.T) {
	pkt := metaFrame("10.0.0.1", "10.0.0.2", 1, 2, 10)
	for _, tc := range []struct {
		name  string
		room  int32
		flags int32
		want  uint64
	}{
		{"eight bytes", 8, 0, 0},
		{"nothing", 0, 0, 0},
		{"flags", 8, 1, errnoOf(22)},
		{"to the limit", skbMaxLen - int32(len(pkt)), 0, 0},
		{"past the limit", skbMaxLen - int32(len(pkt)) + 1, 0, errnoOf(22)},
		{"wrapping length", -1, 0, errnoOf(22)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := tcSKB(pkt)
			got := callMeta(t, s, nil, HelperSkbChangeHead, ctxToR1, movK(R2, tc.room), movK(R3, tc.flags))
			if got != tc.want {
				t.Fatalf("got %#x, want %#x", got, tc.want)
			}
			if tc.want != 0 {
				if !bytes.Equal(s.Data(), pkt) {
					t.Error("a refused call changed the packet")
				}
				return
			}
			want := append(make([]byte, tc.room), pkt...)
			if !bytes.Equal(s.Data(), want) {
				t.Errorf("packet is %d bytes, want %d zeroes then the old frame", len(s.Data()), tc.room)
			}
		})
	}
	t.Run("data pointer sees the new head", func(t *testing.T) {
		s := tcSKB(pkt)
		// After the call, data[8+14+9] is the IPv4 protocol byte again.
		insns := prog(
			movX(R6, R1),
			movK(R2, 8), movK(R3, 0), ctxToR1, callH(HelperSkbChangeHead),
			ldx(SizeW, R2, R6, 76),
			ldx(SizeB, R0, R2, 8+14+9),
			exit(),
		)
		if got := runWith(t, insns, s, nil); got != 6 {
			t.Errorf("protocol byte %d, want 6", got)
		}
	})
	t.Run("not for socket filters", func(t *testing.T) {
		vm, err := New(prog(movX(R6, R1), ctxToR1, movK(R2, 4), movK(R3, 0), callH(HelperSkbChangeHead), exit()))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := vm.RunContext(ctx.NewSKB(progs.TypeSocketFilter, pkt), nil); err == nil {
			t.Error("a read-only packet was grown")
		}
	})
}

func TestSkbLoadBytesRelative(t *testing.T) {
	pkt := metaFrame("10.0.0.1", "10.0.0.2", 1, 2, 10)
	for _, typ := range []progs.Type{progs.TypeSchedCLS, progs.TypeSocketFilter} {
		for _, tc := range []struct {
			name         string
			off, n, from int32
			want         int // the packet index of the bytes, or -1 for an error
		}{
			{"mac header", 0, 14, 0, 0},
			{"mac header at an offset", 12, 2, 0, 12},
			{"network header", 0, 20, 1, 14},
			{"network header at an offset", 9, 1, 1, 23},
			{"end of the packet", int32(len(pkt)) - 14 - 4, 4, 1, len(pkt) - 4},
			{"past the end", int32(len(pkt)) - 14 - 3, 4, 1, -1},
			{"offset above 0xffff", 0x10000, 1, 1, -1},
			{"unknown start header", 0, 4, 2, -1},
			{"huge start header", 0, 4, -1, -1},
		} {
			t.Run(typ.String()+"/"+tc.name, func(t *testing.T) {
				s := ctx.NewSKB(typ, pkt)
				insns := prog(
					movX(R6, R1),
					// Poison the destination so that a clear is visible.
					st(SizeDW, R10, -32, -1), st(SizeDW, R10, -24, -1), st(SizeDW, R10, -16, -1),
					ctxToR1, movK(R2, tc.off), movX(R3, R10), alu64K(ALUAdd, R3, -32), movK(R4, tc.n), movK(R5, tc.from),
					callH(HelperSkbLoadBytesRelative),
					jmpK(JumpEQ, R0, 0, 1),
					exit(),
					ldx(SizeDW, R0, R10, -32),
					exit(),
				)
				got := runWith(t, insns, s, nil)
				if tc.want < 0 {
					if got != errnoOf(14) {
						t.Errorf("got %#x, want -EFAULT", got)
					}
					return
				}
				first := [8]byte{255, 255, 255, 255, 255, 255, 255, 255}
				copy(first[:], pkt[tc.want:tc.want+int(tc.n)])
				if want := binary.LittleEndian.Uint64(first[:]); got != want {
					t.Errorf("first bytes %#x, want %#x", got, want)
				}
			})
		}
	}
	t.Run("bytes", func(t *testing.T) {
		s := tcSKB(pkt)
		insns := prog(
			movX(R6, R1),
			ctxToR1, movK(R2, 9), movX(R3, R10), alu64K(ALUAdd, R3, -8), movK(R4, 1), movK(R5, 1),
			callH(HelperSkbLoadBytesRelative),
			ldx(SizeB, R0, R10, -8),
			exit(),
		)
		if got := runWith(t, insns, s, nil); got != 6 {
			t.Errorf("IPv4 protocol byte: %d, want 6", got)
		}
	})
	t.Run("error zeroes the destination", func(t *testing.T) {
		s := tcSKB(pkt)
		insns := prog(
			movX(R6, R1),
			st(SizeDW, R10, -8, -1),
			ctxToR1, movK(R2, 0x10000), movX(R3, R10), alu64K(ALUAdd, R3, -8), movK(R4, 8), movK(R5, 0),
			callH(HelperSkbLoadBytesRelative),
			ldx(SizeDW, R0, R10, -8),
			exit(),
		)
		if got := runWith(t, insns, s, nil); got != 0 {
			t.Errorf("destination %#x, want zeroes", got)
		}
	})
}

func TestXDPStoreBytes(t *testing.T) {
	pkt := metaFrame("10.0.0.1", "10.0.0.2", 1, 2, 10)
	for _, tc := range []struct {
		name   string
		off, n int32
		want   uint64
	}{
		{"start", 0, 4, 0},
		{"middle", 20, 8, 0},
		{"end", int32(len(pkt)) - 4, 4, 0},
		{"past the end", int32(len(pkt)) - 3, 4, errnoOf(22)},
		{"offset above 0xffff", 0x10000, 4, errnoOf(14)},
		{"negative offset", -1, 4, errnoOf(14)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := ctx.NewXDP(pkt)
			insns := prog(
				movX(R6, R1),
				st(SizeW, R10, -8, 0x04030201), st(SizeW, R10, -4, 0x08070605),
				ctxToR1, movK(R2, tc.off), movX(R3, R10), alu64K(ALUAdd, R3, -8), movK(R4, tc.n),
				callH(HelperXDPStoreBytes),
				exit(),
			)
			if got := runWith(t, insns, x, nil); got != tc.want {
				t.Fatalf("got %#x, want %#x", got, tc.want)
			}
			want := bytes.Clone(pkt)
			if tc.want == 0 {
				copy(want[tc.off:], []byte{1, 2, 3, 4, 5, 6, 7, 8}[:tc.n])
			}
			if !bytes.Equal(x.Data(), want) {
				t.Errorf("packet\n got %x\nwant %x", x.Data(), want)
			}
		})
	}
}

// mtuCheck calls bpf_check_mtu with the given *mtu_len and returns the
// result and what the helper left in *mtu_len.
func mtuCheck(t *testing.T, c ctx.Context, env *ctx.Env, ifindex, mtuIn, diff, flags int32) (ret int32, mtu uint32) {
	t.Helper()
	insns := prog(
		movX(R6, R1),
		st(SizeW, R10, -8, mtuIn),
		ctxToR1, movK(R2, ifindex), movX(R3, R10), alu64K(ALUAdd, R3, -8), movK(R4, diff), movK(R5, flags),
		callH(HelperCheckMTU),
		movX(R7, R0), alu64K(ALULsh, R7, 32),
		ldx(SizeW, R0, R10, -8),
		alu64X(ALUOr, R0, R7),
		exit(),
	)
	got := runWith(t, insns, c, env)
	return int32(got >> 32), uint32(got)
}

func TestCheckMTU(t *testing.T) {
	pkt := metaFrame("10.0.0.1", "10.0.0.2", 1, 2, 100) // 154 bytes
	eth := &ctx.Env{Devices: []ctx.Device{
		{Ifindex: 1, MTU: 140, HardHeaderLen: 14},
		{Ifindex: 2, MTU: 1500, HardHeaderLen: 14},
	}}
	for _, tc := range []struct {
		name             string
		ifindex, in, dif int32
		flags            int32
		wantRet          int32
		wantMTU          uint32
	}{
		{"packet equals the limit", 1, 0, 0, 0, 0, 140},
		{"packet over the limit by one", 1, 0, 1, 0, 1, 140},
		{"shrunk back under", 1, 0, -10, 0, 0, 140},
		{"the device of the packet", 0, 0, 1, 0, 1, 140},
		{"another device", 2, 0, 1000, 0, 0, 1500},
		{"layer 3 length as input at the limit", 1, 140, 0, 0, 0, 140},
		{"layer 3 length as input over", 1, 141, 0, 0, 1, 140},
		{"layer 3 length with len_diff", 2, 1500, -1, 0, 0, 1500},
		{"unknown device", 9, 0, 0, 0, -19, 0},
		{"unknown flag", 1, 0, 0, 2, -22, 0},
		{"segment flag without gso", 1, 0, 0, 1, 0, 140},
		{"segment flag with len_diff", 1, 0, 1, 1, -22, 0},
		{"segment flag with mtu_len", 1, 1, 0, 1, -22, 1},
	} {
		t.Run("skb/"+tc.name, func(t *testing.T) {
			ret, mtu := mtuCheck(t, tcSKB(pkt), eth, tc.ifindex, tc.in, tc.dif, tc.flags)
			if ret != tc.wantRet || mtu != tc.wantMTU {
				t.Errorf("got %d with mtu_len %d, want %d with %d", ret, mtu, tc.wantRet, tc.wantMTU)
			}
		})
	}
	for _, tc := range []struct {
		name             string
		ifindex, in, dif int32
		flags            int32
		wantRet          int32
		wantMTU          uint32
	}{
		{"packet equals the limit", 1, 0, 0, 0, 0, 140},
		{"over the limit", 1, 0, 1, 0, 1, 140},
		{"the device of the packet", 0, 0, 1, 0, 1, 140},
		{"any flag", 1, 99, 0, 1, -22, 99},
		{"unknown device", 9, 99, 0, 0, -19, 99},
	} {
		t.Run("xdp/"+tc.name, func(t *testing.T) {
			// A refused call leaves *mtu_len as it was (99 where it is set).
			ret, mtu := mtuCheck(t, ctx.NewXDP(pkt), eth, tc.ifindex, tc.in, tc.dif, tc.flags)
			if ret != tc.wantRet || mtu != tc.wantMTU {
				t.Errorf("got %d with mtu_len %d, want %d with %d", ret, mtu, tc.wantRet, tc.wantMTU)
			}
		})
	}
	t.Run("default is loopback", func(t *testing.T) {
		ret, mtu := mtuCheck(t, tcSKB(pkt), nil, 0, 0, 65550-154+1, 0)
		if ret != 1 || mtu != 65536 {
			t.Errorf("got %d with mtu_len %d", ret, mtu)
		}
		ret, _ = mtuCheck(t, tcSKB(pkt), nil, 1, 0, 65550-154, 0)
		if ret != 0 {
			t.Errorf("at the limit: %d", ret)
		}
		if ret, _ = mtuCheck(t, tcSKB(pkt), nil, 2, 0, 0, 0); ret != -19 {
			t.Errorf("ifindex 2: %d, want -ENODEV", ret)
		}
	})
	t.Run("gso", func(t *testing.T) {
		// 54 bytes of Ethernet, IPv4 and TCP headers: the segments repeat the
		// 40 bytes from the network header on.
		big := metaFrame("10.0.0.1", "10.0.0.2", 1, 2, 3000)
		dev := &ctx.Env{Devices: []ctx.Device{{Ifindex: 1, MTU: 1500, HardHeaderLen: 14}}}
		for _, tc := range []struct {
			name  string
			size  uint32
			flags int32
			want  int32
		}{
			{"whole packet over, no segment check", 1000, 0, 0},
			{"segments fit", 1000, 1, 0},
			{"segments just fit", 1460, 1, 0},
			{"segments one byte too big", 1461, 1, 2},
			{"not gso", 0, 1, 1},
			{"not gso, no flag", 0, 0, 1},
		} {
			s := tcSKB(big)
			s.GSOSize, s.GSOSegs, s.Family = tc.size, 3, ctx.AFInet
			if ret, _ := mtuCheck(t, s, dev, 1, 0, 0, tc.flags); ret != tc.want {
				t.Errorf("%s: got %d, want %d", tc.name, ret, tc.want)
			}
		}
	})
	t.Run("other contexts", func(t *testing.T) {
		vm, err := New(prog(movX(R6, R1), movK(R2, 0), movX(R3, R10), alu64K(ALUAdd, R3, -8), st(SizeW, R10, -8, 0), movK(R4, 0), movK(R5, 0), callH(HelperCheckMTU), exit()))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := vm.RunContext(ctx.NewRawTracepoint(), nil); err == nil {
			t.Error("a tracing context was accepted")
		}
	})
}

func TestGetSocketCookie(t *testing.T) {
	pkt := metaFrame("10.0.0.1", "10.0.0.2", 1, 2, 0)
	s := tcSKB(pkt)
	if got := callMeta(t, s, nil, HelperGetSocketCookie, ctxToR1); got != 0 {
		t.Errorf("packet without a socket: %#x", got)
	}
	s.Sk = &ctx.Socket{Cookie: 0x1122334455667788}
	if got := callMeta(t, s, nil, HelperGetSocketCookie, ctxToR1); got != 0x1122334455667788 {
		t.Errorf("packet with a socket: %#x", got)
	}
}

func TestGetNetNSCookie(t *testing.T) {
	env := &ctx.Env{NetNSCookie: 0xdead00000001}
	pkt := metaFrame("10.0.0.1", "10.0.0.2", 1, 2, 0)
	for _, tc := range []struct {
		name string
		c    ctx.Context
		set  Instruction
	}{
		{"skb", tcSKB(pkt), ctxToR1},
		{"xdp", ctx.NewXDP(pkt), ctxToR1},
		{"NULL", tcSKB(pkt), movK(R1, 0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := callMeta(t, tc.c, env, HelperGetNetNSCookie, tc.set); got != 0xdead00000001 {
				t.Errorf("got %#x", got)
			}
		})
	}
	if got := callMeta(t, tcSKB(pkt), nil, HelperGetNetNSCookie, ctxToR1); got != 0 {
		t.Errorf("default %#x, want 0", got)
	}
}

func TestGetHashRecalc(t *testing.T) {
	hash := func(s *ctx.SKB) uint64 {
		t.Helper()
		return callMeta(t, s, nil, HelperGetHashRecalc, ctxToR1)
	}
	a := tcSKB(metaFrame("10.0.0.1", "10.0.0.2", 1000, 80, 4))
	h := hash(a)
	if h == 0 || h > 0xffffffff {
		t.Fatalf("hash %#x", h)
	}
	if uint64(a.Hash) != h {
		t.Errorf("skb->hash is %#x after the call, helper returned %#x", a.Hash, h)
	}
	if got := hash(a); got != h {
		t.Errorf("second call %#x, first %#x", got, h)
	}
	if got := hash(tcSKB(metaFrame("10.0.0.2", "10.0.0.1", 80, 1000, 9))); got != h {
		t.Errorf("reverse direction %#x, forward %#x", got, h)
	}
	if got := hash(tcSKB(metaFrame("10.0.0.1", "10.0.0.2", 1001, 80, 4))); got == h {
		t.Errorf("another port gives the same hash %#x", got)
	}
	set := tcSKB(metaFrame("10.0.0.1", "10.0.0.2", 1000, 80, 4))
	set.Hash = 0xabcdef
	if got := hash(set); got != 0xabcdef {
		t.Errorf("preset hash: %#x", got)
	}
	if got := hash(tcSKB([]byte{1, 2, 3})); got == 0 {
		t.Error("runt frame has the hash 0")
	}
}

func TestSkcToTCPRequestSock(t *testing.T) {
	const addr = 0xffff888000003000
	mk := func(state uint32) *ctx.Socket {
		s := tcpSock("127.0.0.1", 8080, "10.0.0.2", 40000, state)
		s.Addr = addr
		return s
	}
	tuple := tcpArgs(v4Tuple("10.0.0.2", 40000, "127.0.0.1", 8080))
	udp := udpSock("127.0.0.1", 8080, "10.0.0.2", 40000)
	udp.Addr = addr
	udp.State = ctx.TCPNewSynRecv
	noAddr := mk(ctx.TCPNewSynRecv)
	noAddr.Addr = 0
	for _, tc := range []struct {
		name string
		sock *ctx.Socket
		want uint64
	}{
		{"request socket", mk(ctx.TCPNewSynRecv), addr},
		{"established", mk(ctx.TCPEstablished), 0},
		{"time wait", mk(ctx.TCPTimeWait), 0},
		{"listener", tcpSock("127.0.0.1", 8080, "", 0, ctx.TCPListen), 0},
		{"UDP", udp, 0},
		{"request socket without an address", noAddr, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			insns := prog(lookup(HelperSkcLookupTCP, tuple), movX(R1, R0), callH(HelperSkcToTCPRequestSock), exit())
			got := runSock(t, insns, tc.sock)
			if got != tc.want {
				t.Errorf("got %#x, want %#x", got, tc.want)
			}
		})
	}
	t.Run("NULL", func(t *testing.T) {
		if got := runSock(t, prog(movK(R1, 0), callH(HelperSkcToTCPRequestSock), exit())); got != 0 {
			t.Errorf("got %#x", got)
		}
	})
}
