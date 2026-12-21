package ctx

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestParseSocketTuple(t *testing.T) {
	v4 := []byte{10, 0, 0, 1, 10, 0, 0, 2, 0x1f, 0x90, 0x00, 0x50}
	got, ok := ParseSocketTuple(v4)
	want := SocketTuple{Src: netip.MustParseAddr("10.0.0.1"), Dst: netip.MustParseAddr("10.0.0.2"), SrcPort: 8080, DstPort: 80}
	if !ok || got != want {
		t.Errorf("IPv4: %+v, %v; want %+v", got, ok, want)
	}
	v6 := make([]byte, 36)
	v6[15], v6[31] = 1, 2
	binary.BigEndian.PutUint16(v6[32:], 1)
	binary.BigEndian.PutUint16(v6[34:], 2)
	got, ok = ParseSocketTuple(v6)
	if !ok || got.Src != netip.MustParseAddr("::1") || got.Dst != netip.MustParseAddr("::2") || got.SrcPort != 1 || got.DstPort != 2 {
		t.Errorf("IPv6: %+v, %v", got, ok)
	}
	for _, n := range []int{0, 8, 16, 35, 37} {
		if _, ok := ParseSocketTuple(make([]byte, n)); ok {
			t.Errorf("size %d accepted", n)
		}
	}
}

func TestSocketImage(t *testing.T) {
	s := &Socket{
		Family: AFInet, Type: SockStream, Protocol: ProtoTCP, State: TCPEstablished,
		LocalIP: netip.MustParseAddr("192.0.2.1"), LocalPort: 0x1234,
		RemoteIP: netip.MustParseAddr("192.0.2.2"), RemotePort: 0x5678,
		Mark: 9, Priority: 8, BoundDev: 7, RxQueueMapping: -1,
		TCP: TCPInfo{SndCwnd: 10, SackedOut: 20, BytesReceived: 1 << 33, IcskRetransmits: 5},
	}
	img := s.SockImage()
	if len(img) != SockImageSize {
		t.Fatalf("size %d", len(img))
	}
	le := binary.LittleEndian
	for _, c := range []struct {
		name string
		off  int
		got  uint64
		want uint64
	}{
		{"bound_dev_if", 0, uint64(le.Uint32(img[0:])), 7},
		{"family", 4, uint64(le.Uint32(img[4:])), 2},
		{"mark", 16, uint64(le.Uint32(img[16:])), 9},
		{"priority", 20, uint64(le.Uint32(img[20:])), 8},
		{"src_port host order", 44, uint64(le.Uint32(img[44:])), 0x1234},
		{"dst_port network order", 48, uint64(binary.BigEndian.Uint16(img[48:])), 0x5678},
		{"dst_port padding", 50, uint64(le.Uint16(img[50:])), 0},
		{"state", 72, uint64(le.Uint32(img[72:])), 1},
		{"rx_queue_mapping", 76, uint64(le.Uint32(img[76:])), 0xffffffff},
	} {
		if c.got != c.want {
			t.Errorf("%s at %d: %#x, want %#x", c.name, c.off, c.got, c.want)
		}
	}
	if string(img[24:28]) != "\xc0\x00\x02\x01" || string(img[52:56]) != "\xc0\x00\x02\x02" {
		t.Errorf("addresses %x %x", img[24:28], img[52:56])
	}
	tcp := s.TCPSockImage()
	if len(tcp) != TCPSockImageSize || le.Uint32(tcp[0:]) != 10 || le.Uint32(tcp[76:]) != 20 || le.Uint64(tcp[80:]) != 1<<33 || le.Uint32(tcp[108:]) != 5 {
		t.Errorf("tcp image %x", tcp)
	}
	if &s.SockImage()[0] != &img[0] || &s.TCPSockImage()[0] != &tcp[0] {
		t.Error("images are rebuilt on every call")
	}
}

func TestSocketImageIPv6(t *testing.T) {
	s := &Socket{Family: AFInet6, LocalIP: netip.MustParseAddr("fd00::1")}
	img := s.SockImage()
	if img[28] != 0xfd || img[43] != 1 || string(img[24:28]) != "\x00\x00\x00\x00" {
		t.Errorf("src_ip fields %x", img[24:44])
	}
	m := &Socket{Family: AFInet6, LocalIP: netip.MustParseAddr("::ffff:10.1.2.3")}
	img = m.SockImage()
	if string(img[24:28]) != "\x0a\x01\x02\x03" {
		t.Errorf("v4-mapped address: src_ip4 %x", img[24:28])
	}
}

func TestFindSocketNilEnv(t *testing.T) {
	var e *Env
	if e.FindSocket(ProtoTCP, SocketTuple{}, 0) != nil || e.ListenerOf(&Socket{}) != nil {
		t.Error("a nil Env finds sockets")
	}
}

func TestSocketImageMappedAddresses(t *testing.T) {
	conn := &Socket{Family: AFInet, Protocol: ProtoTCP, LocalIP: netip.MustParseAddr("127.0.0.1"), RemoteIP: netip.MustParseAddr("10.1.2.3")}
	img := conn.SockImage()
	if string(img[36:44]) != "\x00\x00\xff\xff\x7f\x00\x00\x01" || string(img[64:72]) != "\x00\x00\xff\xff\x0a\x01\x02\x03" || string(img[24:28]) != "\x7f\x00\x00\x01" {
		t.Errorf("connected socket: %x", img[24:72])
	}
	lis := &Socket{Family: AFInet, Protocol: ProtoTCP, LocalIP: netip.MustParseAddr("127.0.0.1")}
	udp := &Socket{Family: AFInet, Protocol: ProtoUDP, LocalIP: netip.MustParseAddr("127.0.0.1"), RemoteIP: netip.MustParseAddr("10.1.2.3")}
	for name, s := range map[string]*Socket{"listener": lis, "udp": udp} {
		if img := s.SockImage(); string(img[28:44]) != string(make([]byte, 16)) {
			t.Errorf("%s: ip6 fields %x", name, img[28:44])
		}
	}
}
