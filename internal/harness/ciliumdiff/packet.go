package ciliumdiff

import (
	"encoding/binary"
	"net"
	"net/netip"
)

// TCPv4 describes an IPv4 TCP segment without payload.
type TCPv4 struct {
	SrcMAC, DstMAC net.HardwareAddr
	Src, Dst       netip.Addr
	SrcPort        uint16
	DstPort        uint16
	Flags          byte
	Seq, Ack       uint32
	TTL            byte
}

// TCP flag bits.
const (
	TCPFin byte = 1 << iota
	TCPSyn
	TCPRst
	TCPPsh
	TCPAck
)

// Frame returns the Ethernet frame: 14 bytes of Ethernet, 20 of IPv4 and 20 of
// TCP, checksums filled in.
func (p TCPv4) Frame() []byte {
	b := make([]byte, 14+20+20)
	copy(b[0:], p.DstMAC)
	copy(b[6:], p.SrcMAC)
	binary.BigEndian.PutUint16(b[12:], 0x0800)
	ip := b[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], 40)
	binary.BigEndian.PutUint16(ip[4:], 0x1234)
	binary.BigEndian.PutUint16(ip[6:], 0x4000) // DF
	ip[8] = p.TTL
	if ip[8] == 0 {
		ip[8] = 64
	}
	ip[9] = 6
	s, d := p.Src.As4(), p.Dst.As4()
	copy(ip[12:], s[:])
	copy(ip[16:], d[:])
	binary.BigEndian.PutUint16(ip[10:], ^fold(sum(ip, 0)))
	tcp := b[34:]
	binary.BigEndian.PutUint16(tcp[0:], p.SrcPort)
	binary.BigEndian.PutUint16(tcp[2:], p.DstPort)
	binary.BigEndian.PutUint32(tcp[4:], p.Seq)
	binary.BigEndian.PutUint32(tcp[8:], p.Ack)
	tcp[12] = 5 << 4
	tcp[13] = p.Flags
	binary.BigEndian.PutUint16(tcp[14:], 64240)
	pseudo := sum(s[:], 0)
	pseudo = sum(d[:], pseudo)
	pseudo += 6 + uint32(len(tcp))
	binary.BigEndian.PutUint16(tcp[16:], ^fold(sum(tcp, pseudo)))
	return b
}

func sum(b []byte, acc uint32) uint32 {
	for i := 0; i+1 < len(b); i += 2 {
		acc += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		acc += uint32(b[len(b)-1]) << 8
	}
	return acc
}

func fold(acc uint32) uint16 {
	for acc>>16 != 0 {
		acc = acc&0xffff + acc>>16
	}
	return uint16(acc)
}
