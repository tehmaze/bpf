package ebpf

import (
	"bytes"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
)

func TestSkbAdjustRoom(t *testing.T) {
	frame := metaFrame("10.0.0.1", "10.0.0.2", 1000, 80, 20) // 74 bytes
	zeros := func(n int) []byte { return make([]byte, n) }
	grown := func(off, n int) []byte {
		return bytes.Join([][]byte{frame[:off], zeros(n), frame[off:]}, nil)
	}
	cut := func(off, n int) []byte { return append(bytes.Clone(frame[:off]), frame[off+n:]...) }
	enc2 := uint64(14) << AdjRoomEncapL2Shift

	for _, tc := range []struct {
		name  string
		diff  int32
		mode  uint64
		flags uint64
		want  uint64
		out   []byte // nil: unchanged
	}{
		{"net grow", 8, AdjRoomNet, 0, 0, grown(34, 8)},
		{"net shrink", -8, AdjRoomNet, 0, 0, cut(34, 8)},
		{"mac grow", 8, AdjRoomMAC, 0, 0, grown(14, 8)},
		{"mac shrink", -8, AdjRoomMAC, 0, 0, cut(14, 8)},
		{"zero", 0, AdjRoomNet, 0, 0, nil},
		{"shrink to the header", -40, AdjRoomNet, 0, 0, cut(34, 40)},
		{"shrink into the header", -41, AdjRoomNet, 0, errnoOf(skbENOTSUPP), nil},
		{"shrink all", -60, AdjRoomNet, 0, errnoOf(skbENOTSUPP), nil},
		{"too far", 4096, AdjRoomNet, 0, errnoOf(eFAULT), nil},
		{"too far, shrinking", -4096, AdjRoomNet, 0, errnoOf(eFAULT), nil},
		{"largest", 4095, AdjRoomNet, 0, 0, grown(34, 4095)},
		{"bad mode", 8, 2, 0, errnoOf(skbENOTSUPP), nil},
		{"unknown flag", 8, AdjRoomNet, 1 << 20, errnoOf(eINVAL), nil},
		{"fixed gso", 8, AdjRoomNet, AdjRoomFixedGSO, 0, grown(34, 8)},
		{"no csum reset", -8, AdjRoomNet, AdjRoomNoCsumReset, 0, cut(34, 8)},
		{"encap on a shrink", -8, AdjRoomNet, AdjRoomEncapL3IPv4, errnoOf(eINVAL), nil},
		{"decap on a grow", 8, AdjRoomNet, AdjRoomDecapL3IPv4, errnoOf(eINVAL), nil},
		{"encap ipv4 in udp", 28, AdjRoomMAC, AdjRoomEncapL3IPv4 | AdjRoomEncapL4UDP, 0, grown(14, 28)},
		{"encap with both l3", 28, AdjRoomMAC, AdjRoomEncapL3IPv4 | AdjRoomEncapL3IPv6, errnoOf(eINVAL), nil},
		{"encap with both l4", 28, AdjRoomMAC, AdjRoomEncapL3IPv4 | AdjRoomEncapL4GRE | AdjRoomEncapL4UDP, errnoOf(eINVAL), nil},
		{"encap l2 eth", 42, AdjRoomMAC, AdjRoomEncapL3IPv4 | AdjRoomEncapL4UDP | AdjRoomEncapL2Eth | enc2, 0, grown(14, 42)},
		{"encap l2 eth without a length", 42, AdjRoomMAC, AdjRoomEncapL3IPv4 | AdjRoomEncapL2Eth, errnoOf(eINVAL), nil},
		{"encap l2 longer than the room", 8, AdjRoomMAC, AdjRoomEncapL3IPv4 | enc2, errnoOf(eINVAL), nil},
		{"l4 flag without l3", 8, AdjRoomNet, AdjRoomEncapL4UDP, 0, grown(34, 8)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := tcSKB(frame)
			got := callMeta(t, s, nil, HelperSkbAdjustRoom, ctxToR1, movK(R2, tc.diff),
				movK(R3, int32(tc.mode)), LdImm64(R4, tc.flags))
			if got != tc.want {
				t.Fatalf("returned %#x, want %#x", got, tc.want)
			}
			want := tc.out
			if want == nil {
				want = frame
			}
			if !bytes.Equal(s.Data(), want) {
				t.Errorf("packet is %d bytes, want %d", len(s.Data()), len(want))
			}
		})
	}

	t.Run("encapsulating twice", func(t *testing.T) {
		s := tcSKB(frame)
		call := func() uint64 {
			return callMeta(t, s, nil, HelperSkbAdjustRoom, ctxToR1, movK(R2, 20), movK(R3, AdjRoomMAC),
				LdImm64(R4, AdjRoomEncapL3IPv4))
		}
		if got := call(); got != 0 {
			t.Fatalf("first call returned %#x", got)
		}
		if got := call(); got != errnoOf(skbEALREADY) {
			t.Errorf("second call returned %#x, want -EALREADY", got)
		}
	})

	t.Run("decap sets the protocol", func(t *testing.T) {
		s := tcSKB(frame)
		got := callMeta(t, s, nil, HelperSkbAdjustRoom, ctxToR1, movK(R2, -20), movK(R3, AdjRoomMAC),
			LdImm64(R4, AdjRoomDecapL3IPv6))
		if got != 0 || s.Protocol != skbProtoIPv6 {
			t.Errorf("returned %#x, protocol %#x", got, s.Protocol)
		}
	})

	t.Run("ipv6 base header", func(t *testing.T) {
		v6 := make([]byte, 14+40+20)
		v6[12], v6[13] = 0x86, 0xdd
		s := tcSKB(v6)
		if got := callMeta(t, s, nil, HelperSkbAdjustRoom, ctxToR1, movK(R2, 4), movK(R3, AdjRoomNet), movK(R4, 0)); got != 0 {
			t.Fatalf("returned %#x", got)
		}
		if len(s.Data()) != len(v6)+4 {
			t.Errorf("packet is %d bytes", len(s.Data()))
		}
		if got := callMeta(t, s, nil, HelperSkbAdjustRoom, ctxToR1, movK(R2, -25), movK(R3, AdjRoomNet), movK(R4, 0)); got != errnoOf(skbENOTSUPP) {
			t.Errorf("shrink below 40 returned %#x", got)
		}
	})

	t.Run("not ip", func(t *testing.T) {
		arp := bytes.Clone(frame)
		arp[12], arp[13] = 0x08, 0x06
		if got := callMeta(t, tcSKB(arp), nil, HelperSkbAdjustRoom, ctxToR1, movK(R2, 8), movK(R3, 0), movK(R4, 0)); got != errnoOf(skbENOTSUPP) {
			t.Errorf("returned %#x", got)
		}
	})

	t.Run("old kernel", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			mode  int32
			flags uint64
		}{{"mac mode", AdjRoomMAC, 0}, {"flags", AdjRoomNet, AdjRoomFixedGSO}} {
			s := tcSKB(frame)
			s.Kernel = bpf.KernelVersion{Major: 4, Minor: 19}
			want := errnoOf(skbENOTSUPP)
			if tc.flags != 0 {
				want = errnoOf(eINVAL)
			}
			if got := callMeta(t, s, nil, HelperSkbAdjustRoom, ctxToR1, movK(R2, 8), movK(R3, tc.mode), LdImm64(R4, tc.flags)); got != want {
				t.Errorf("%s: returned %#x, want %#x", tc.name, got, want)
			}
		}
	})
}

func TestSkbChangeProto(t *testing.T) {
	v4 := metaFrame("10.0.0.1", "10.0.0.2", 1000, 80, 20)
	v6 := make([]byte, 14+40+20)
	v6[12], v6[13] = 0x86, 0xdd
	for i := 14; i < len(v6); i++ {
		v6[i] = byte(i)
	}
	for _, tc := range []struct {
		name   string
		frame  []byte
		proto  uint64
		flags  uint64
		want   uint64
		size   int
		proto2 uint32
	}{
		{"4 to 6", v4, skbProtoIPv6, 0, 0, len(v4) + 20, skbProtoIPv6},
		{"6 to 4", v6, skbProtoIPv4, 0, 0, len(v6) - 20, skbProtoIPv4},
		{"same protocol", v4, skbProtoIPv4, 0, errnoOf(skbENOTSUPP), len(v4), skbProtoIPv4},
		{"other protocol", v4, 0x0608, 0, errnoOf(skbENOTSUPP), len(v4), skbProtoIPv4},
		{"host order", v4, 0x0800, 0, errnoOf(skbENOTSUPP), len(v4), skbProtoIPv4},
		{"high bits are ignored", v4, 1<<32 | skbProtoIPv6, 0, 0, len(v4) + 20, skbProtoIPv6},
		{"flags", v4, skbProtoIPv6, 1, errnoOf(eINVAL), len(v4), skbProtoIPv4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := tcSKB(tc.frame)
			got := callMeta(t, s, nil, HelperSkbChangeProto, ctxToR1, LdImm64(R2, tc.proto), LdImm64(R3, tc.flags))
			if got != tc.want || len(s.Data()) != tc.size || s.Protocol != tc.proto2 {
				t.Errorf("returned %#x, %d bytes, protocol %#x; want %#x, %d, %#x",
					got, len(s.Data()), s.Protocol, tc.want, tc.size, tc.proto2)
			}
		})
	}
	t.Run("the room is after the link layer header", func(t *testing.T) {
		s := tcSKB(v4)
		callMeta(t, s, nil, HelperSkbChangeProto, ctxToR1, LdImm64(R2, skbProtoIPv6), movK(R3, 0))
		want := bytes.Join([][]byte{v4[:14], make([]byte, 20), v4[14:]}, nil)
		if !bytes.Equal(s.Data(), want) {
			t.Errorf("packet %x", s.Data()[:40])
		}
		s = tcSKB(v6)
		callMeta(t, s, nil, HelperSkbChangeProto, ctxToR1, LdImm64(R2, skbProtoIPv4), movK(R3, 0))
		if want := append(bytes.Clone(v6[:14]), v6[34:]...); !bytes.Equal(s.Data(), want) {
			t.Errorf("packet %x", s.Data()[:40])
		}
	})
}

func TestSkbTunnelOpt(t *testing.T) {
	// setOpts runs bpf_skb_set_tunnel_opt on size bytes of the words 1, 2,
	// 3 and so on from the stack.
	setOpts := func(t *testing.T, s *ctx.SKB, size int) uint64 {
		t.Helper()
		var fill []Instruction
		for i := 0; i < size; i += 4 {
			fill = append(fill, st(SizeW, R10, int16(-256+i), int32(i/4+1)))
		}
		setup := append([]Instruction{ctxToR1}, fill...)
		setup = append(setup, movX(R2, R10), alu64K(ALUAdd, R2, -256), movK(R3, int32(size)))
		return callMeta(t, s, nil, HelperSkbSetTunnelOpt, setup...)
	}
	// getOpts runs bpf_skb_get_tunnel_opt into a buffer of size bytes that
	// starts out as 0xff; it copies the first and the last word of the
	// buffer to cb[0] and cb[1] of the context.
	getOpts := func(t *testing.T, s *ctx.SKB, size int) uint64 {
		t.Helper()
		var fill []Instruction
		for i := 0; i < size; i += 4 {
			fill = append(fill, st(SizeW, R10, int16(-512+i), -1))
		}
		insns := prog(movX(R6, R1), fill, ctxToR1, movX(R2, R10), alu64K(ALUAdd, R2, -512), movK(R3, int32(size)),
			callH(HelperSkbGetTunnelOpt), movX(R7, R0),
			ldx(SizeW, R2, R10, -512), stx(SizeW, R6, R2, 48),
			ldx(SizeW, R2, R10, int16(-512+size-4)), stx(SizeW, R6, R2, 52),
			movX(R0, R7), exit())
		return runWith(t, insns, s, nil)
	}
	withKey := func(t *testing.T) *ctx.SKB {
		s := tcSKB(ipFrame())
		callMeta(t, s, nil, HelperSkbSetTunnelKey, ctxToR1, st(SizeDW, R10, -48, 0), st(SizeDW, R10, -40, 0),
			st(SizeDW, R10, -32, 0), st(SizeDW, R10, -24, 0), st(SizeDW, R10, -16, 0), st(SizeW, R10, -8, 0),
			movX(R2, R10), alu64K(ALUAdd, R2, -48), movK(R3, 44), movK(R4, 0))
		if s.Tunnel == nil {
			t.Fatal("no tunnel key")
		}
		return s
	}

	t.Run("set and get", func(t *testing.T) {
		for _, size := range []int{4, 8, 252} {
			s := withKey(t)
			if got := setOpts(t, s, size); got != 0 {
				t.Fatalf("size %d: set returned %#x", size, got)
			}
			if len(s.Tunnel.Opts) != size || s.Tunnel.Opts[0] != 1 || s.Tunnel.Opts[size-4] != byte(size/4) {
				t.Errorf("size %d: options %x", size, s.Tunnel.Opts)
			}
			if got := getOpts(t, s, size); got != uint64(size) {
				t.Errorf("size %d: get returned %#x", size, got)
			}
			if s.CB[0] != 1 || s.CB[1] != uint32(size/4) {
				t.Errorf("size %d: first and last word %#x %#x", size, s.CB[0], s.CB[1])
			}
		}
	})
	t.Run("a larger buffer is zero-filled", func(t *testing.T) {
		s := withKey(t)
		setOpts(t, s, 8)
		if got := getOpts(t, s, 16); got != 8 || s.CB[0] != 1 || s.CB[1] != 0 {
			t.Errorf("get returned %#x, words %#x %#x", got, s.CB[0], s.CB[1])
		}
	})
	t.Run("a smaller buffer", func(t *testing.T) {
		s := withKey(t)
		setOpts(t, s, 8)
		if got := getOpts(t, s, 4); got != errnoOf(skbENOMEM) || s.CB[0] != 0 {
			t.Errorf("get returned %#x, first word %#x", got, s.CB[0])
		}
	})
	t.Run("set errors", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			size int
			want uint64
		}{
			{"unaligned", 6, errnoOf(eINVAL)},
			{"unaligned and large", 255, errnoOf(eINVAL)},
			{"above the limit", 256, errnoOf(skbENOMEM)},
		} {
			s := withKey(t)
			if got := setOpts(t, s, tc.size); got != tc.want || len(s.Tunnel.Opts) != 0 {
				t.Errorf("%s: set returned %#x", tc.name, got)
			}
		}
		if got := setOpts(t, tcSKB(ipFrame()), 4); got != errnoOf(eINVAL) {
			t.Errorf("without a tunnel key: set returned %#x", got)
		}
		s := tcSKB(ipFrame())
		s.Tunnel = &ctx.TunnelKey{Received: true, Opts: []byte{1, 2, 3, 4}}
		if got := setOpts(t, s, 4); got != errnoOf(eINVAL) {
			t.Errorf("on received metadata: set returned %#x", got)
		}
		if got := getOpts(t, s, 4); got != 4 {
			t.Errorf("on received metadata: get returned %#x", got)
		}
	})
	t.Run("get errors", func(t *testing.T) {
		if got := getOpts(t, tcSKB(ipFrame()), 8); got != errnoOf(eNOENT) {
			t.Errorf("without a tunnel: get returned %#x", got)
		}
		if got := getOpts(t, withKey(t), 8); got != errnoOf(eNOENT) {
			t.Errorf("without options: get returned %#x", got)
		}
	})
	t.Run("a new key drops the options", func(t *testing.T) {
		s := withKey(t)
		setOpts(t, s, 4)
		callMeta(t, s, nil, HelperSkbSetTunnelKey, ctxToR1, st(SizeDW, R10, -48, 0), st(SizeDW, R10, -40, 0),
			st(SizeDW, R10, -32, 0), st(SizeDW, R10, -24, 0), st(SizeDW, R10, -16, 0), st(SizeW, R10, -8, 0),
			movX(R2, R10), alu64K(ALUAdd, R2, -48), movK(R3, 44), movK(R4, 0))
		if len(s.Tunnel.Opts) != 0 {
			t.Errorf("options %x", s.Tunnel.Opts)
		}
	})
}

// TestSkbReshapeShortPackets runs every path of the helpers on packets of
// every length up to the headers and past them, with each protocol: none of
// them may panic, and the packet must keep a sane length.
func TestSkbReshapeShortPackets(t *testing.T) {
	protos := []uint16{0x0800, 0x86dd, 0x0806}
	diffs := []int32{-4095, -67, -20, -14, -1, 0, 8, 20, 4096}
	flagSets := []uint64{0, AdjRoomFixedGSO, AdjRoomEncapL3IPv4 | AdjRoomEncapL4UDP, AdjRoomEncapL3IPv6,
		AdjRoomEncapL3IPv4 | AdjRoomEncapL2Eth | 14<<AdjRoomEncapL2Shift, AdjRoomDecapL3IPv4, AdjRoomDecapL3IPv6,
		AdjRoomDecapL4UDP, 1 << 40}
	var lengths []int
	for n := 0; n <= 60; n++ {
		lengths = append(lengths, n)
	}
	lengths = append(lengths, 74, 130)
	for _, n := range lengths {
		for _, p := range protos {
			frame := make([]byte, n)
			if n >= 14 {
				frame[12], frame[13] = byte(p>>8), byte(p)
			}
			for _, diff := range diffs {
				for _, mode := range []int32{AdjRoomNet, AdjRoomMAC, 2} {
					for _, flags := range flagSets {
						s := tcSKB(frame)
						callMeta(t, s, nil, HelperSkbAdjustRoom, ctxToR1, movK(R2, diff), movK(R3, mode), LdImm64(R4, flags))
						if got := len(s.Data()) - n; got < -4095 || got > 4095 {
							t.Fatalf("len %d proto %#x diff %d: packet changed by %d", n, p, diff, got)
						}
					}
				}
			}
			for _, to := range []uint64{skbProtoIPv4, skbProtoIPv6} {
				callMeta(t, tcSKB(frame), nil, HelperSkbChangeProto, ctxToR1, LdImm64(R2, to), movK(R3, 0))
			}
			for _, size := range []int32{0, 4, 8, 255, 256} {
				s := tcSKB(frame)
				s.Tunnel = &ctx.TunnelKey{}
				callMeta(t, s, nil, HelperSkbSetTunnelOpt, ctxToR1, movX(R2, R10), alu64K(ALUAdd, R2, -256), movK(R3, size))
				callMeta(t, s, nil, HelperSkbGetTunnelOpt, ctxToR1, movX(R2, R10), alu64K(ALUAdd, R2, -256), movK(R3, size))
			}
		}
	}
}

func TestSkbAdjustRoomUnnamedFlags(t *testing.T) {
	arp := metaFrame("10.0.0.1", "10.0.0.2", 1, 2, 4)
	arp[12], arp[13] = 0x08, 0x06
	for _, tc := range []struct {
		name  string
		k     bpf.KernelVersion
		flags uint64
		want  uint64
	}{
		{"bit 11 on 7.3", bpf.KernelVersion{Major: 7, Minor: 3}, 1 << 11, errnoOf(skbENOTSUPP)},
		{"bit 12 on 7.3", bpf.KernelVersion{Major: 7, Minor: 3}, 1 << 12, errnoOf(skbENOTSUPP)},
		{"bit 12 on 7.2", bpf.KernelVersion{Major: 7, Minor: 2}, 1 << 12, errnoOf(eINVAL)},
		{"bit 13 on 7.3", bpf.KernelVersion{Major: 7, Minor: 3}, 1 << 13, errnoOf(eINVAL)},
		{"bit 20 on 7.3", bpf.KernelVersion{Major: 7, Minor: 3}, 1 << 20, errnoOf(eINVAL)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := tcSKB(arp)
			s.Kernel = tc.k
			if got := callMeta(t, s, nil, HelperSkbAdjustRoom, ctxToR1, movK(R2, 8), movK(R3, 0), LdImm64(R4, tc.flags)); got != tc.want {
				t.Errorf("returned %#x", got)
			}
		})
	}
}

func TestSkbAdjustRoomCutsPastTheEnd(t *testing.T) {
	v6 := make([]byte, 120)
	v6[12], v6[13] = 0x86, 0xdd
	s := tcSKB(v6)
	got := callMeta(t, s, nil, HelperSkbAdjustRoom, ctxToR1, movK(R2, -67), movK(R3, AdjRoomNet), LdImm64(R4, AdjRoomDecapL3IPv4))
	if got != errnoOf(skbENOMEM) || len(s.Data()) != 120 {
		t.Errorf("returned %#x, %d bytes", got, len(s.Data()))
	}
}

func TestSkbAdjustRoomReleases(t *testing.T) {
	frame := metaFrame("10.0.0.1", "10.0.0.2", 1000, 80, 20)
	kv := func(major, minor uint16) bpf.KernelVersion { return bpf.KernelVersion{Major: major, Minor: minor} }
	eth := uint64(AdjRoomEncapL3IPv4 | AdjRoomEncapL2Eth | 14<<AdjRoomEncapL2Shift)
	for _, tc := range []struct {
		name  string
		k     bpf.KernelVersion
		diff  int32
		flags uint64
		want  uint64
		proto uint32
	}{
		{"no csum reset on 5.10", kv(5, 10), 8, AdjRoomNoCsumReset, 0, skbProtoIPv4},
		{"encap l2 eth on 5.10", kv(5, 10), 28, eth, errnoOf(eINVAL), skbProtoIPv4},
		{"encap l2 eth on 5.15", kv(5, 15), 28, eth, 0, skbProtoIPv4},
		{"encap v6 sets the protocol", kv(6, 1), 40, AdjRoomEncapL3IPv6, 0, skbProtoIPv6},
		{"unknown flag and bad length, 7.2", kv(7, 2), 5000, 1 << 12, errnoOf(eINVAL), skbProtoIPv4},
		{"unknown flag, 7.3", kv(7, 3), 8, 1 << 13, errnoOf(eINVAL), skbProtoIPv4},
		{"both decap l3 flags", kv(6, 6), -20, AdjRoomDecapL3IPv4 | AdjRoomDecapL3IPv6, errnoOf(eINVAL), skbProtoIPv4},
		{"decap l4 on 7.2", kv(7, 2), -8, AdjRoomDecapL4UDP, errnoOf(eINVAL), skbProtoIPv4},
		{"decap l4 alone on 7.3", kv(7, 3), -8, AdjRoomDecapL4UDP, errnoOf(eINVAL), skbProtoIPv4},
		{"decap l4 alone to the header on 7.3", kv(7, 3), -40, AdjRoomDecapL4UDP, 0, skbProtoIPv4},
		{"decap l4 with l3 in mac mode on 7.3", kv(7, 3), -28, AdjRoomDecapL3IPv4 | AdjRoomDecapL4UDP, 0, skbProtoIPv4},
		{"bad length and bad mode on 4.19", kv(4, 19), 5000, 0, errnoOf(skbENOTSUPP), skbProtoIPv4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := tcSKB(frame)
			s.Kernel = tc.k
			got := callMeta(t, s, nil, HelperSkbAdjustRoom, ctxToR1, movK(R2, tc.diff), movK(R3, AdjRoomMAC), LdImm64(R4, tc.flags))
			if got != tc.want || (got == 0 && s.Protocol != tc.proto) {
				t.Errorf("returned %#x, protocol %#x; want %#x, %#x", got, s.Protocol, tc.want, tc.proto)
			}
		})
	}
}
