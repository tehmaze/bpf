package ebpf

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/tehmaze/bpf/ebpf/ctx"
)

// ipChecksum is the Internet checksum of an IPv4 header whose checksum field
// is zero.
func ipChecksum(h []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(h); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(h[i:]))
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// ipFrame is metaFrame with a valid IPv4 header checksum.
func ipFrame() []byte {
	b := metaFrame("10.0.0.1", "10.0.0.2", 1000, 80, 10)
	binary.BigEndian.PutUint16(b[24:], ipChecksum(b[14:34]))
	return b
}

func TestCsumReplace(t *testing.T) {
	const csumOff = 14 + 10
	// The new frame is the old one with the bytes at off replaced; the
	// checksum the helper must produce is the one of the new header.
	type edit struct {
		off  int
		with []byte
	}
	size2 := edit{14 + 8, []byte{0x40, 0x11}} // ttl and protocol
	size4 := edit{14 + 12, []byte{192, 168, 1, 9}}
	for _, tc := range []struct {
		name string
		edit edit
		size int32
		diff bool
	}{
		{"two bytes", size2, 2, false},
		{"four bytes", size4, 4, false},
		{"diff", size4, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := ipFrame()
			want := bytes.Clone(old)
			copy(want[tc.edit.off:], tc.edit.with)
			binary.BigEndian.PutUint16(want[24:], 0)
			binary.BigEndian.PutUint16(want[24:], ipChecksum(want[14:34]))

			from := old[tc.edit.off : tc.edit.off+int(tc.size)]
			to := tc.edit.with
			var f, to32 uint32
			switch tc.size {
			case 2:
				f, to32 = uint32(binary.LittleEndian.Uint16(from)), uint32(binary.LittleEndian.Uint16(to))
			case 4:
				f, to32 = binary.LittleEndian.Uint32(from), binary.LittleEndian.Uint32(to)
			default:
				// The diff of csum_diff: the sum of the new word less the old.
				f, to32 = 0, csumAdd(^binary.LittleEndian.Uint32(old[tc.edit.off:]), binary.LittleEndian.Uint32(to))
			}
			s := tcSKB(old)
			ret := callMeta(t, s, nil, HelperL3CsumReplace, ctxToR1, movK(R2, csumOff),
				LdImm64(R3, uint64(f)), LdImm64(R4, uint64(to32)),
				movK(R5, tc.size))
			if ret != 0 {
				t.Fatalf("ret %#x", ret)
			}
			// The helper only fixes the checksum; apply the edit to the frame
			// as a program would, then compare the checksum field.
			got := binary.BigEndian.Uint16(s.Data()[24:])
			if wantSum := binary.BigEndian.Uint16(want[24:]); got != wantSum {
				t.Errorf("checksum %#04x, want %#04x", got, wantSum)
			}
		})
	}
}

func TestCsumReplaceErrors(t *testing.T) {
	for _, tc := range []struct {
		name  string
		l4    bool
		off   int32
		from  int32
		flags int32
		want  uint64
	}{
		{"l3 bad size", false, 24, 0, 3, errnoOf(22)},
		{"l3 size 0 with from", false, 24, 5, 0, errnoOf(22)},
		{"l3 field mask only", false, 24, 0, 16 | 2, errnoOf(22)},
		{"l3 pseudo header", false, 24, 0, CsumPseudoHdr | 2, errnoOf(22)},
		{"odd offset", false, 25, 0, 2, errnoOf(14)},
		{"offset above 0xffff", false, 0x10000, 0, 2, errnoOf(14)},
		{"checksum past the end", false, 1000, 0, 2, errnoOf(14)},
		{"bad flags beat bad offset", false, 25, 0, 1 << 8, errnoOf(22)},
		{"bad offset beats bad size", false, 25, 0, 3, errnoOf(14)},
		{"l4 bad size", true, 24, 0, 6, errnoOf(22)},
		{"l4 flag 1<<8", true, 24, 0, 1 << 8, errnoOf(22)},
		{"l4 pseudo", true, 24, 0, CsumPseudoHdr | 2, 0},
		{"l4 mangled 0", true, 24, 0, CsumMarkMangled0 | CsumMarkEnforce | 2, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := HelperL3CsumReplace
			if tc.l4 {
				id = HelperL4CsumReplace
			}
			got := callMeta(t, tcSKB(ipFrame()), nil, id, ctxToR1, movK(R2, tc.off), movK(R3, tc.from), movK(R4, 7), movK(R5, tc.flags))
			if got != tc.want {
				t.Errorf("got %#x, want %#x", got, tc.want)
			}
		})
	}
}

func TestL4CsumPseudoUpdatesComplete(t *testing.T) {
	// The field is 4 bytes, from 0 to 1: the sums move by one, and with
	// BPF_F_PSEUDO_HDR on a complete checksum skb->csum moves with them.
	for _, tc := range []struct {
		name     string
		flags    int32
		complete bool
		change   bool
	}{
		{"pseudo with complete csum", CsumPseudoHdr | 4, true, true},
		{"no pseudo flag", 4, true, false},
		{"pseudo, checksum not complete", CsumPseudoHdr | 4, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := tcSKB(ipFrame())
			s.Csum, s.CsumComplete = 0x1234, tc.complete
			callMeta(t, s, nil, HelperL4CsumReplace, ctxToR1, movK(R2, 24), movK(R3, 0), movK(R4, 1), movK(R5, tc.flags))
			want := uint32(0x1234)
			if tc.change {
				want = ^csumAdd(csumAdd(^uint32(0x1234), ^uint32(0)), 1)
			}
			if s.Csum != want {
				t.Errorf("skb->csum %#x, want %#x", s.Csum, want)
			}
		})
	}
}

func TestSkbChangeTail(t *testing.T) {
	frame := ipFrame()
	for _, tc := range []struct {
		name  string
		n     int32
		flags int32
		want  uint64
		size  int
	}{
		{"same", int32(len(frame)), 0, 0, len(frame)},
		{"trim", 60, 0, 0, 60},
		{"to the network header", 14, 0, 0, 14},
		{"below the network header", 13, 0, errnoOf(22), len(frame)},
		{"grow", 200, 0, 0, 200},
		{"to the limit", skbMaxLen, 0, 0, skbMaxLen},
		{"past the limit", skbMaxLen + 1, 0, errnoOf(22), len(frame)},
		{"flags", 60, 1, errnoOf(22), len(frame)},
		{"negative", -1, 0, errnoOf(22), len(frame)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := tcSKB(frame)
			got := callMeta(t, s, nil, HelperSkbChangeTail, ctxToR1, movK(R2, tc.n), movK(R3, tc.flags))
			if got != tc.want {
				t.Fatalf("got %#x, want %#x", got, tc.want)
			}
			out := s.Data()
			if len(out) != tc.size {
				t.Fatalf("packet is %d bytes, want %d", len(out), tc.size)
			}
			keep := min(len(out), len(frame))
			if !bytes.Equal(out[:keep], frame[:keep]) {
				t.Error("the front of the packet changed")
			}
			if !bytes.Equal(out[keep:], make([]byte, len(out)-keep)) {
				t.Error("grown bytes are not zero")
			}
		})
	}
}

func TestSkbChangeType(t *testing.T) {
	for _, tc := range []struct {
		name  string
		from  uint32
		to    int32
		want  uint64
		type_ uint32
	}{
		{"host to other host", 0, 3, 0, 3},
		{"other host to host", 3, 0, 0, 0},
		{"to multicast", 0, 2, 0, 2},
		{"to 4", 0, 4, errnoOf(22), 0},
		{"from 4", 4, 0, errnoOf(22), 4},
		{"from 5", 5, 1, errnoOf(22), 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := tcSKB(ipFrame())
			s.PktType = tc.from
			got := callMeta(t, s, nil, HelperSkbChangeType, ctxToR1, movK(R2, tc.to))
			if got != tc.want || s.PktType != tc.type_ {
				t.Errorf("got %#x and type %d, want %#x and %d", got, s.PktType, tc.want, tc.type_)
			}
		})
	}
}

func TestRedirect(t *testing.T) {
	for _, tc := range []struct {
		name   string
		xdp    bool
		ifx    int32
		flags  int32
		want   uint64
		target *ctx.Redirect
	}{
		{"tc", false, 5, 0, 7, &ctx.Redirect{Ifindex: 5}},
		{"tc ingress", false, 5, 1, 7, &ctx.Redirect{Ifindex: 5, Flags: 1}},
		{"tc flag 2", false, 5, 2, 2, nil},
		{"xdp", true, 6, 0, 4, &ctx.Redirect{Ifindex: 6}},
		{"xdp ingress", true, 6, 1, 0, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var c ctx.Context
			var target func() *ctx.Redirect
			if tc.xdp {
				x := ctx.NewXDP(ipFrame())
				c, target = x, func() *ctx.Redirect { return x.Redirect }
			} else {
				s := tcSKB(ipFrame())
				c, target = s, func() *ctx.Redirect { return s.Redirect }
			}
			got := runWith(t, prog(movK(R1, tc.ifx), movK(R2, tc.flags), callH(HelperRedirect), exit()), c, nil)
			if got != tc.want {
				t.Errorf("verdict %d, want %d", got, tc.want)
			}
			if g := target(); (g == nil) != (tc.target == nil) || (g != nil && *g != *tc.target) {
				t.Errorf("target %+v, want %+v", g, tc.target)
			}
		})
	}
}

func TestXDPLoadBytes(t *testing.T) {
	pkt := ipFrame()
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
			// The buffer is read back as the program's return value.
			insns := prog(
				movX(R6, R1),
				st(SizeDW, R10, -8, 0), st(SizeW, R10, -4, 0),
				ctxToR1, movK(R2, tc.off), movX(R3, R10), alu64K(ALUAdd, R3, -8), movK(R4, tc.n),
				callH(HelperXDPLoadBytes),
				exit(),
			)
			if got := runWith(t, insns, x, nil); got != tc.want {
				t.Fatalf("got %#x, want %#x", got, tc.want)
			}
		})
	}
	x := ctx.NewXDP(pkt)
	insns := prog(
		movX(R6, R1), st(SizeDW, R10, -8, 0),
		ctxToR1, movK(R2, 12), movX(R3, R10), alu64K(ALUAdd, R3, -8), movK(R4, 2),
		callH(HelperXDPLoadBytes),
		ldx(SizeH, R0, R10, -8),
		exit(),
	)
	if got, want := runWith(t, insns, x, nil), uint64(binary.LittleEndian.Uint16(pkt[12:])); got != want {
		t.Errorf("loaded %#x, want %#x", got, want)
	}
	insns = prog(ctxToR1, callH(HelperXDPGetBuffLen), exit())
	insns = append([]Instruction{movX(R6, R1)}, insns...)
	if got := runWith(t, insns, ctx.NewXDP(pkt), nil); got != uint64(len(pkt)) {
		t.Errorf("buff len %d, want %d", got, len(pkt))
	}
}

// failIf makes a program exit with the value of r unless it is 0.
func failIf(r Register) []Instruction {
	return []Instruction{JeqImm(r, 0, 2), movX(R0, r), exit()}
}

func TestTunnelKey(t *testing.T) {
	// The program sets the key it builds at fp-48 (id 0x01020304, remote
	// 0x0a010203, local 0x0a040506, tos 7, ttl 9), reads it back at fp-96 and
	// returns the word at off of the result, or the helper's error.
	run := func(c *ctx.SKB, size, setFlags, getFlags int32, off int16, set bool) uint64 {
		body := []any{
			movX(R6, R1),
			st(SizeW, R10, -48, 0x01020304), st(SizeW, R10, -44, 0x0a010203),
			st(SizeDW, R10, -40, 0), st(SizeW, R10, -32, 0),
			st(SizeW, R10, -28, 0x0907), st(SizeW, R10, -24, 0), st(SizeW, R10, -20, 0x0a040506),
			st(SizeDW, R10, -96, -1), st(SizeDW, R10, -88, -1), st(SizeDW, R10, -80, -1),
			st(SizeDW, R10, -72, -1), st(SizeDW, R10, -64, -1), st(SizeW, R10, -56, -1),
		}
		if set {
			body = append(body, ctxToR1, movX(R2, R10), alu64K(ALUAdd, R2, -48), movK(R3, size), movK(R4, setFlags),
				callH(HelperSkbSetTunnelKey), failIf(R0))
		}
		body = append(body, ctxToR1, movX(R2, R10), alu64K(ALUAdd, R2, -96), movK(R3, size), movK(R4, getFlags),
			callH(HelperSkbGetTunnelKey), failIf(R0), ldx(SizeW, R0, R10, -96+off), exit())
		return runWith(t, prog(body...), c, nil)
	}
	for _, tc := range []struct {
		name  string
		off   int16
		want  uint64
		sized int32
	}{
		{"id", 0, 0x01020304, 44},
		{"remote is the local address set", 4, 0x0a040506, 44},
		{"local is the remote address set", 28, 0x0a010203, 44},
		{"tos and ttl", 20, 0x0907, 44},
		{"old layout, 28 bytes: no local address was set", 4, 0, 28},
		{"old layout, 24 bytes, nothing after", 24, 0xffffffff, 24},
		{"old layout, 8 bytes keeps the id", 0, 0x01020304, 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := run(tcSKB(ipFrame()), tc.sized, 0, 0, tc.off, true); got != tc.want {
				t.Errorf("got %#x, want %#x", got, tc.want)
			}
		})
	}
	for _, tc := range []struct {
		name  string
		set   int32
		flags uint64 // the tunnel flags after a get with BPF_F_TUNINFO_FLAGS
	}{
		{"new key", 0, 0x2005},
		{"zero csum", 1 << 1, 0x2004},
		{"don't fragment", 1 << 2, 0x2105},
		{"sequence number", 1 << 3, 0x200d},
		{"no tunnel key", 1 << 4, 0x2001},
	} {
		t.Run("tunnel flags, "+tc.name, func(t *testing.T) {
			got := run(tcSKB(ipFrame()), 44, tc.set, 1<<4, 20, true)
			// Bytes 22 and 23 hold the flags, the high byte first.
			if want := 0x0907 | uint64(tc.flags>>8)<<16 | uint64(tc.flags&0xff)<<24; got != want {
				t.Errorf("got %#x, want %#x", got, want)
			}
		})
	}
	for _, tc := range []struct {
		name     string
		size     int32
		set, get int32
		doSet    bool
		want     uint64
	}{
		{"get without a tunnel", 44, 0, 0, false, errnoOf(22)},
		{"get with a bad flag", 44, 0, 2, true, errnoOf(22)},
		{"get of an IPv6 key at 22 bytes", 22, 1, 1, true, errnoOf(22)},
		{"get of the other family", 44, 0, 1, true, errnoOf(skbEPROTO)},
		{"get with an odd size", 12, 0, 0, true, errnoOf(22)},
		{"set with a bad flag", 44, 1 << 8, 0, true, errnoOf(22)},
		{"set with an odd size", 12, 0, 0, true, errnoOf(22)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := run(tcSKB(ipFrame()), tc.size, tc.set, tc.get, 0, tc.doSet); got != tc.want {
				t.Errorf("got %#x, want %#x", got, tc.want)
			}
		})
	}
}
