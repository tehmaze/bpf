package bpfpolicy

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/tehmaze/bpf/ebpf/ctx"
)

// Sock is a struct sock a program reads: the common part every protocol has,
// plus the type and protocol of the socket.
type Sock struct {
	// Family is skc_family, AF_INET (2) or AF_INET6 (10) for the sockets the
	// address filters accept.
	Family uint16

	// Type is sk_type, SOCK_STREAM (1) or SOCK_DGRAM (2), and Protocol
	// sk_protocol, such as IPPROTO_TCP (6).
	Type, Protocol uint16

	// State is skc_state, such as TCP_SYN_SENT (2).
	State uint8

	// Saddr and Daddr are the local and the remote address, Sport and Dport
	// the ports in host byte order. An IPv4 address fills the 32-bit
	// members, any other the 128-bit ones.
	Saddr, Daddr netip.Addr
	Sport, Dport uint16

	// Mark and Priority are sk_mark and sk_priority.
	Mark, Priority uint32
}

// sock makes the struct sock of s in kernel memory. The kernel keeps the
// addresses and the remote port in network byte order, the local port in
// host order.
func (w *world) sock(s *Sock) (*ctx.Object, error) {
	o, err := w.k.Alloc("sock")
	if err != nil {
		return nil, err
	}
	for _, f := range []struct {
		path string
		v    uint64
	}{
		{"__sk_common.skc_family", uint64(s.Family)},
		{"__sk_common.skc_state", uint64(s.State)},
		{"__sk_common.skc_num", uint64(s.Sport)},
		{"__sk_common.skc_dport", uint64(bswap16(s.Dport))},
		{"sk_type", uint64(s.Type)},
		{"sk_protocol", uint64(s.Protocol)},
		{"sk_mark", uint64(s.Mark)},
		{"sk_priority", uint64(s.Priority)},
	} {
		if err := o.Set(f.path, f.v); err != nil {
			return nil, err
		}
	}
	for _, a := range []struct {
		addr     netip.Addr
		v4, v6   string
		describe string
	}{
		{s.Saddr, "__sk_common.skc_rcv_saddr", "__sk_common.skc_v6_rcv_saddr", "source"},
		{s.Daddr, "__sk_common.skc_daddr", "__sk_common.skc_v6_daddr", "destination"},
	} {
		switch {
		case !a.addr.IsValid():
		case a.addr.Is4():
			b := a.addr.As4()
			if err := o.Set(a.v4, uint64(binary.LittleEndian.Uint32(b[:]))); err != nil {
				return nil, err
			}
		default:
			b := a.addr.As16()
			if err := o.SetBytes(a.v6, b[:]); err != nil {
				return nil, fmt.Errorf("%s address: %w", a.describe, err)
			}
		}
	}
	return o, nil
}

func bswap16(v uint16) uint16 { return v<<8 | v>>8 }

// Names of the socket address families, protocols and TCP states by number,
// as Tetragon prints them and accepts them in the Family, Protocol and State
// filters.
var (
	familyNames = map[uint64]string{
		0: "AF_UNSPEC", 1: "AF_UNIX", 2: "AF_INET", 3: "AF_AX25", 4: "AF_IPX",
		5: "AF_APPLETALK", 6: "AF_NETROM", 7: "AF_BRIDGE", 8: "AF_ATMPVC",
		9: "AF_X25", 10: "AF_INET6", 11: "AF_ROSE", 13: "AF_NETBEUI",
		14: "AF_SECURITY", 15: "AF_KEY", 16: "AF_NETLINK", 17: "AF_PACKET",
		18: "AF_ASH", 19: "AF_ECONET", 20: "AF_ATMSVC", 21: "AF_RDS",
		22: "AF_SNA", 23: "AF_IRDA", 24: "AF_PPPOX", 25: "AF_WANPIPE",
		26: "AF_LLC", 27: "AF_IB", 28: "AF_MPLS", 29: "AF_CAN", 30: "AF_TIPC",
		31: "AF_BLUETOOTH", 32: "AF_IUCV", 33: "AF_RXRPC", 34: "AF_ISDN",
		35: "AF_PHONET", 36: "AF_IEEE802154", 37: "AF_CAIF", 38: "AF_ALG",
		39: "AF_NFC", 40: "AF_VSOCK", 41: "AF_KCM", 42: "AF_QIPCRTR",
		43: "AF_SMC", 44: "AF_XDP", 45: "AF_MCTP",
	}

	protocolNames = map[uint64]string{
		0: "IPPROTO_IP", 1: "IPPROTO_ICMP", 2: "IPPROTO_IGMP", 4: "IPPROTO_IPIP",
		6: "IPPROTO_TCP", 8: "IPPROTO_EGP", 12: "IPPROTO_PUP", 17: "IPPROTO_UDP",
		22: "IPPROTO_IDP", 29: "IPPROTO_TP", 33: "IPPROTO_DCCP", 41: "IPPROTO_IPV6",
		46: "IPPROTO_RSVP", 47: "IPPROTO_GRE", 50: "IPPROTO_ESP", 51: "IPPROTO_AH",
		92: "IPPROTO_MTP", 94: "IPPROTO_BEETPH", 98: "IPPROTO_ENCAP",
		103: "IPPROTO_PIM", 108: "IPPROTO_COMP", 132: "IPPROTO_SCTP",
		136: "IPPROTO_UDPLITE", 137: "IPPROTO_MPLS", 143: "IPPROTO_ETHERNET",
		255: "IPPROTO_RAW", 262: "IPPROTO_MPTCP",
	}

	stateNames = map[uint64]string{
		1: "TCP_ESTABLISHED", 2: "TCP_SYN_SENT", 3: "TCP_SYN_RECV",
		4: "TCP_FIN_WAIT1", 5: "TCP_FIN_WAIT2", 6: "TCP_TIME_WAIT",
		7: "TCP_CLOSE", 8: "TCP_CLOSE_WAIT", 9: "TCP_LAST_ACK",
		10: "TCP_LISTEN", 11: "TCP_CLOSING", 12: "TCP_NEW_SYN_RECV",
	}

	typeNames = map[uint64]string{
		1: "SOCK_STREAM", 2: "SOCK_DGRAM", 3: "SOCK_RAW", 4: "SOCK_RDM",
		5: "SOCK_SEQPACKET", 6: "SOCK_DCCP", 7: "SOCK_PACKET",
	}
)

// numberOf returns the number a name stands for in table, and false for a
// name the table lacks.
func numberOf(table map[uint64]string, name string) (uint64, bool) {
	for n, s := range table {
		if s == name {
			return n, true
		}
	}
	return 0, false
}

// SockFromNames makes a Sock of the names the exported events use, such as
// "AF_INET", "SOCK_STREAM", "IPPROTO_TCP" and "TCP_SYN_SENT". A name the
// tables lack must be a number; an empty one stands for zero.
func SockFromNames(family, typ, protocol, state string) (Sock, error) {
	var s Sock
	for _, f := range []struct {
		name  string
		table map[uint64]string
		set   func(uint64)
	}{
		{family, familyNames, func(n uint64) { s.Family = uint16(n) }},
		{typ, typeNames, func(n uint64) { s.Type = uint16(n) }},
		{protocol, protocolNames, func(n uint64) { s.Protocol = uint16(n) }},
		{state, stateNames, func(n uint64) { s.State = uint8(n) }},
	} {
		if f.name == "" {
			continue
		}
		n, ok := numberOf(f.table, f.name)
		if !ok {
			var err error
			if n, err = strconv.ParseUint(f.name, 10, 16); err != nil {
				return s, fmt.Errorf("bpfpolicy: unknown socket name %q", f.name)
			}
		}
		f.set(n)
	}
	return s, nil
}

// sockAddr reads the address of a policy value.
func sockAddr(v string) (netip.Addr, uint32, error) {
	if strings.Contains(v, "/") {
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return netip.Addr{}, 0, fmt.Errorf("CIDR is invalid: %w", err)
		}
		return p.Addr(), uint32(p.Bits()), nil //nolint:gosec // at most 128.
	}
	a, err := netip.ParseAddr(v)
	if err != nil {
		return netip.Addr{}, 0, fmt.Errorf("IP address is invalid: %w", err)
	}
	return a, uint32(a.BitLen()), nil //nolint:gosec // at most 128.
}
