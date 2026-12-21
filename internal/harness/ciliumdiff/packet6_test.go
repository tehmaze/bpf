package ciliumdiff

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// checksumOK checks the upper-layer checksum of an IPv6 frame the long way:
// it lays out the pseudo-header of RFC 8200 section 8.1 as bytes, appends the
// message and adds it up as 16-bit words; a message whose checksum is right
// sums to 0xffff.
func checksumOK(t *testing.T, frame []byte, proto byte, msg []byte) bool {
	t.Helper()
	ip := frame[14:54]
	pseudo := append([]byte{}, ip[8:40]...)
	pseudo = binary.BigEndian.AppendUint32(pseudo, uint32(len(msg)))
	pseudo = append(pseudo, 0, 0, 0, proto)
	all := append(pseudo, msg...)
	if len(all)%2 == 1 {
		all = append(all, 0)
	}
	var acc uint64
	for i := 0; i < len(all); i += 2 {
		acc += uint64(binary.BigEndian.Uint16(all[i:]))
	}
	for acc>>16 != 0 {
		acc = acc&0xffff + acc>>16
	}
	return acc == 0xffff
}

// chain walks the extension headers behind the IPv6 header and returns the
// protocol of the upper layer, the kinds of the headers in order and the
// upper-layer message.
func chain(t *testing.T, frame []byte) (proto byte, kinds []byte, msg []byte) {
	t.Helper()
	ip := frame[14:]
	if got := binary.BigEndian.Uint16(frame[12:]); got != 0x86dd {
		t.Fatalf("ethertype %#x", got)
	}
	if ip[0]>>4 != 6 {
		t.Fatalf("version %d", ip[0]>>4)
	}
	payload := int(binary.BigEndian.Uint16(ip[4:]))
	if len(ip) != 40+payload {
		t.Fatalf("payload length field %d, frame has %d after the header", payload, len(ip)-40)
	}
	next, off := ip[6], 40
	for next == ipv6HopByHop || next == ipv6DestOpts {
		kinds = append(kinds, next)
		size := 8 * (int(ip[off+1]) + 1)
		next, off = ip[off], off+size
	}
	return next, kinds, ip[off:]
}

func TestTCPv6Frame(t *testing.T) {
	a, b := netip.MustParseAddr("fd00:10:1::10"), netip.MustParseAddr("fd00:10:1::20")
	base := TCPv6{SrcMAC: podAMAC, DstMAC: nodeMAC, Src: a, Dst: b, SrcPort: 40000, DstPort: 8080, Flags: TCPSyn, Seq: 7, Ack: 9}
	tests := []struct {
		name  string
		ext   []ExtHdr
		kinds []byte
	}{
		{"plain", nil, nil},
		{"hop-by-hop", []ExtHdr{{Kind: ipv6HopByHop}}, []byte{ipv6HopByHop}},
		{"destination options with an option", []ExtHdr{{Kind: ipv6DestOpts, Options: []byte{0x3e, 4, 1, 2, 3, 4}}}, []byte{ipv6DestOpts}},
		{"two headers", []ExtHdr{{Kind: ipv6HopByHop, Options: make([]byte, 12)}, {Kind: ipv6DestOpts}}, []byte{ipv6HopByHop, ipv6DestOpts}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := base
			p.Ext = tc.ext
			f := p.Frame()
			proto, kinds, tcp := chain(t, f)
			if proto != ipv6TCP || string(kinds) != string(tc.kinds) {
				t.Fatalf("chain: upper layer %d, headers %v; want 6, %v", proto, kinds, tc.kinds)
			}
			if len(tcp) != 20 {
				t.Fatalf("TCP segment is %d bytes", len(tcp))
			}
			if !checksumOK(t, f, ipv6TCP, tcp) {
				t.Errorf("TCP checksum %#x is wrong", binary.BigEndian.Uint16(tcp[16:]))
			}
			if got := binary.BigEndian.Uint16(tcp[0:]); got != 40000 {
				t.Errorf("source port %d", got)
			}
			if tcp[13] != TCPSyn || binary.BigEndian.Uint32(tcp[4:]) != 7 || binary.BigEndian.Uint32(tcp[8:]) != 9 {
				t.Errorf("flags or numbers: % x", tcp[4:14])
			}
			bad := append([]byte{}, f...)
			bad[len(bad)-1] ^= 0x10
			if checksumOK(t, bad, ipv6TCP, bad[len(bad)-20:]) {
				t.Errorf("the check accepts a corrupted segment")
			}
			if f[14+7] != 64 {
				t.Errorf("default hop limit %d", f[14+7])
			}
		})
	}
}

func TestICMPv6Frame(t *testing.T) {
	a, b := netip.MustParseAddr("fd00:10:1::10"), netip.MustParseAddr("fd00:10:1::20")
	t.Run("echo request", func(t *testing.T) {
		f := EchoRequestV6(podAMAC, nodeMAC, a, b, 0x1234, 7).Frame()
		proto, kinds, msg := chain(t, f)
		if proto != ipv6ICMPv6 || len(kinds) != 0 {
			t.Fatalf("chain: %d, %v", proto, kinds)
		}
		if msg[0] != 128 || msg[1] != 0 || binary.BigEndian.Uint16(msg[4:]) != 0x1234 || binary.BigEndian.Uint16(msg[6:]) != 7 {
			t.Errorf("message % x", msg)
		}
		if !checksumOK(t, f, ipv6ICMPv6, msg) {
			t.Errorf("checksum %#x is wrong", binary.BigEndian.Uint16(msg[2:]))
		}
	})
	t.Run("neighbour solicitation", func(t *testing.T) {
		router := netip.MustParseAddr("fd00:10:1::1")
		f := NeighborSolicitation(podAMAC, a, router).Frame()
		proto, _, msg := chain(t, f)
		if proto != ipv6ICMPv6 || msg[0] != 135 {
			t.Fatalf("protocol %d, type %d", proto, msg[0])
		}
		if !checksumOK(t, f, ipv6ICMPv6, msg) {
			t.Errorf("checksum %#x is wrong", binary.BigEndian.Uint16(msg[2:]))
		}
		if got := netip.AddrFrom16([16]byte(msg[8:24])); got != router {
			t.Errorf("target %v", got)
		}
		if msg[24] != 1 || msg[25] != 1 || string(msg[26:32]) != string(podAMAC) {
			t.Errorf("source link-layer option % x", msg[24:])
		}
		if got := netip.AddrFrom16([16]byte(f[14+24 : 14+40])); got != netip.MustParseAddr("ff02::1:ff00:1") {
			t.Errorf("destination %v is not the solicited-node group of the target", got)
		}
		if string(f[0:6]) != string([]byte{0x33, 0x33, 0xff, 0, 0, 1}) {
			t.Errorf("destination MAC % x", f[0:6])
		}
		if f[14+7] != 255 {
			t.Errorf("hop limit %d, neighbour discovery needs 255", f[14+7])
		}
	})
}

func TestExtHdrBytes(t *testing.T) {
	for n := 0; n < 20; n++ {
		b := ExtHdr{Kind: ipv6HopByHop, Options: make([]byte, n)}.bytes(ipv6TCP)
		if len(b)%8 != 0 || len(b) < 8 {
			t.Fatalf("%d option bytes: header of %d bytes", n, len(b))
		}
		if b[0] != ipv6TCP || int(b[1]) != len(b)/8-1 {
			t.Errorf("%d option bytes: next %d, length field %d for %d bytes", n, b[0], b[1], len(b))
		}
	}
	// The default header carries one PadN of four bytes: 2 + (1, 4, 0, 0, 0, 0).
	if got := (ExtHdr{Kind: ipv6DestOpts}).bytes(ipv6TCP); string(got) != string([]byte{6, 0, 1, 4, 0, 0, 0, 0}) {
		t.Errorf("empty header: % x", got)
	}
	// Seven bytes of options leave one byte to fill: Pad1.
	if got := (ExtHdr{Kind: ipv6DestOpts, Options: []byte{0x3e, 3, 1, 2, 3}}).bytes(ipv6TCP); len(got) != 8 || got[7] != 0 {
		t.Errorf("Pad1: % x", got)
	}
}
