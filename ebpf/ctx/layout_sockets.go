package ctx

import (
	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// Releases that added socket context fields, as the verifier oracle saw
// them: sockV515 is the first one that has sk_reuseport_md.sk (Linux 5.10
// refuses it), sockV61 the first with bpf_sk_lookup.ingress_ifindex and
// sockV66 the first with bpf_sock_ops.skb_hwtstamp. Linux 5.4 is sockV54
// and 5.10 sockV510.
var (
	sockV515 = bpf.KernelVersion{Major: 5, Minor: 15}
	sockV61  = bpf.KernelVersion{Major: 6, Minor: 1}
	sockV66  = bpf.KernelVersion{Major: 6, Minor: 6}
)

// Offsets of the fields of struct sk_msg_md (include/uapi/linux/bpf.h).
const (
	skMsgData       = 0
	skMsgDataEnd    = 8
	skMsgFamily     = 16
	skMsgRemoteIP4  = 20
	skMsgLocalIP4   = 24
	skMsgRemoteIP6  = 28
	skMsgLocalIP6   = 44
	skMsgRemotePort = 60
	skMsgLocalPort  = 64
	skMsgSize       = 68
	skMsgSk         = 72
	skMsgStructSize = 80
)

// skMsgLayout is the context of a BPF_PROG_TYPE_SK_MSG program: the message
// that a socket sends. data and data_end bound the first bytes of the
// message, which the program reads and writes like packet data; the rest is
// the connection's addresses and the length of the message. Every field is
// read-only and takes whole loads only. sk is the socket itself, never NULL,
// from Linux 5.10 on.
var skMsgLayout = &Layout{
	Type: progs.TypeSKMsg, Struct: "sk_msg_md", Size: skMsgStructSize,
	Fields: []Field{
		{Name: "data", Off: skMsgData, Size: 8, Kind: KindPacket, Read: true},
		{Name: "data_end", Off: skMsgDataEnd, Size: 8, Kind: KindPacketEnd, Read: true},
		{Name: "family", Off: skMsgFamily, Size: 4, Read: true},
		{Name: "remote_ip4", Off: skMsgRemoteIP4, Size: 4, Read: true},
		{Name: "local_ip4", Off: skMsgLocalIP4, Size: 4, Read: true},
		{Name: "remote_ip6", Off: skMsgRemoteIP6, Size: 16, Read: true, Narrow: narrowWord},
		{Name: "local_ip6", Off: skMsgLocalIP6, Size: 16, Read: true, Narrow: narrowWord},
		{Name: "remote_port", Off: skMsgRemotePort, Size: 4, Read: true},
		{Name: "local_port", Off: skMsgLocalPort, Size: 4, Read: true},
		{Name: "size", Off: skMsgSize, Size: 4, Read: true, Since: sockV54},
		{Name: "sk", Off: skMsgSk, Size: 8, Kind: KindSocket, Read: true, Since: sockV510},
	},
}

// Offsets of the fields of struct sk_reuseport_md.
const (
	reuseportData        = 0
	reuseportDataEnd     = 8
	reuseportLen         = 16
	reuseportEthProtocol = 20
	reuseportIPProtocol  = 24
	reuseportBindInany   = 28
	reuseportHash        = 32
	reuseportSk          = 40
	reuseportMigratingSk = 48
	reuseportStructSize  = 56
)

// reuseportLayout is the context of a BPF_PROG_TYPE_SK_REUSEPORT program:
// the packet that a reuseport group is to receive. data and data_end bound
// the packet, which the program may read. sk is the socket that the packet
// was addressed to, never NULL. Every field is read-only and takes whole
// loads, except that len, ip_protocol and bind_inany also take loads of one
// and two bytes and eth_protocol of two. Bytes 36 to 39 are padding.
// migrating_sk, there from 5.15 like sk, is the socket whose connections move
// to another one of the group, or NULL.
var reuseportLayout = &Layout{
	Type: progs.TypeSKReuseport, Struct: "sk_reuseport_md", Size: reuseportStructSize,
	Fields: []Field{
		{Name: "data", Off: reuseportData, Size: 8, Kind: KindPacket, Read: true},
		{Name: "data_end", Off: reuseportDataEnd, Size: 8, Kind: KindPacketEnd, Read: true},
		{Name: "len", Off: reuseportLen, Size: 4, Read: true, Narrow: narrow12},
		{Name: "eth_protocol", Off: reuseportEthProtocol, Size: 4, Read: true, Narrow: 1 << 2},
		{Name: "ip_protocol", Off: reuseportIPProtocol, Size: 4, Read: true, Narrow: narrow12},
		{Name: "bind_inany", Off: reuseportBindInany, Size: 4, Read: true, Narrow: narrow12},
		{Name: "hash", Off: reuseportHash, Size: 4, Read: true},
		{Name: "sk", Off: reuseportSk, Size: 8, Kind: KindSocket, Read: true, Since: sockV515},
		{Name: "migrating_sk", Off: reuseportMigratingSk, Size: 8, Kind: KindSocketOrNull, Read: true, Since: sockV515},
	},
}

// Offsets of the fields of struct bpf_sk_lookup.
const (
	lookupSk         = 0
	lookupFamily     = 8
	lookupProtocol   = 12
	lookupRemoteIP4  = 16
	lookupRemoteIP6  = 20
	lookupRemotePort = 36
	lookupLocalIP4   = 40
	lookupLocalIP6   = 44
	lookupLocalPort  = 60
	lookupIngressIf  = 64
	// bpf_sk_lookup is 8-byte aligned (it opens with an 8-byte union), so the
	// four bytes after ingress_ifindex are tail padding and sizeof is 72.
	lookupStructSize = 72
)

// lookupLayout is the context of a BPF_PROG_TYPE_SK_LOOKUP program: the
// connection attempt that the program may steer to a socket. sk is the
// socket that an earlier program chose, or NULL. remote_port is a 16-bit
// value in a 4-byte slot, which a program may load as the two halves of the
// slot too. Every field is read-only and, but for sk, takes loads of one and
// two bytes as well as whole ones; the addresses of IPv6 also take words.
// ingress_ifindex, the interface the packet arrived on, is there from Linux
// 6.1. No field of the struct is left out.
var lookupLayout = &Layout{
	Type: progs.TypeSKLookup, Struct: "bpf_sk_lookup", Size: lookupStructSize,
	Fields: []Field{
		{Name: "sk", Off: lookupSk, Size: 8, Kind: KindFullSocketOrNull, Read: true},
		{Name: "family", Off: lookupFamily, Size: 4, Read: true, Narrow: narrow12},
		{Name: "protocol", Off: lookupProtocol, Size: 4, Read: true, Narrow: narrow12},
		{Name: "remote_ip4", Off: lookupRemoteIP4, Size: 4, Read: true, Narrow: narrow12},
		{Name: "remote_ip6", Off: lookupRemoteIP6, Size: 16, Read: true, Narrow: narrow12 | narrowWord},
		{Name: "remote_port", Off: lookupRemotePort, Size: 4, Read: true, Narrow: narrow12},
		{Name: "local_ip4", Off: lookupLocalIP4, Size: 4, Read: true, Narrow: narrow12},
		{Name: "local_ip6", Off: lookupLocalIP6, Size: 16, Read: true, Narrow: narrow12 | narrowWord},
		{Name: "local_port", Off: lookupLocalPort, Size: 4, Read: true, Narrow: narrow12},
		{Name: "ingress_ifindex", Off: lookupIngressIf, Size: 4, Read: true, Narrow: narrow12, Since: sockV61},
	},
}

// Offsets of the fields of struct bpf_sock_ops.
const (
	sockOpsOp            = 0
	sockOpsArgs          = 4
	sockOpsFamily        = 20
	sockOpsRemoteIP4     = 24
	sockOpsLocalIP4      = 28
	sockOpsRemoteIP6     = 32
	sockOpsLocalIP6      = 48
	sockOpsRemotePort    = 64
	sockOpsLocalPort     = 68
	sockOpsIsFullsock    = 72
	sockOpsSkTxhash      = 164
	sockOpsBytesReceived = 168
	sockOpsBytesAcked    = 176
	sockOpsSk            = 184
	sockOpsSKBData       = 192
	sockOpsSKBDataEnd    = 200
	sockOpsSKBLen        = 208
	sockOpsSKBTCPFlags   = 212
	sockOpsSKBHwtstamp   = 216
	sockOpsStructSize    = 224
)

// sockOpsLayout is the context of a BPF_PROG_TYPE_SOCK_OPS program: a
// change of state of a TCP connection. op says which, args are its
// arguments, and the fields after them describe the connection. The layout
// is read-only except for two 32-bit stores: the first word of args, which
// the kernel calls reply and a program sets to answer the callback, and
// sk_txhash. The other 32-bit fields take whole loads only, bytes_received
// and bytes_acked 8-byte loads, and sk, the socket, which is NULL until the
// connection has one, only a load of all 8 bytes. skb_data and skb_data_end
// (from Linux 5.10) bound the packet of a header option callback, which the
// program may read and not write; skb_len (from 5.10) and skb_hwtstamp (from
// 6.6) describe it; skb_tcp_flags (from 5.10) carries its flags and takes
// loads of one and two bytes at its start too.
var sockOpsLayout = newSockOpsLayout()

func newSockOpsLayout() *Layout {
	l := &Layout{Type: progs.TypeSockOps, Struct: "bpf_sock_ops", Size: sockOpsStructSize}
	word := func(name string, off uint32) {
		l.Fields = append(l.Fields, Field{Name: name, Off: off, Size: 4, Read: true})
	}
	word("op", sockOpsOp)
	for i := range uint32(4) {
		word("args", sockOpsArgs+4*i)
		if i == 0 {
			// The kernel lets a program store only to reply, which shares
			// its offset with args[0].
			l.Fields[len(l.Fields)-1].Write = true
		}
	}
	word("family", sockOpsFamily)
	word("remote_ip4", sockOpsRemoteIP4)
	word("local_ip4", sockOpsLocalIP4)
	l.Fields = append(l.Fields,
		Field{Name: "remote_ip6", Off: sockOpsRemoteIP6, Size: 16, Read: true, Narrow: narrowWord},
		Field{Name: "local_ip6", Off: sockOpsLocalIP6, Size: 16, Read: true, Narrow: narrowWord},
	)
	word("remote_port", sockOpsRemotePort)
	word("local_port", sockOpsLocalPort)
	// is_fullsock to sk_txhash are 24 words of TCP state, in this order.
	for i, name := range sockOpsTCPWords {
		word(name, sockOpsIsFullsock+4*uint32(i))
		if name == "sk_txhash" {
			l.Fields[len(l.Fields)-1].Write = true
		}
	}
	l.Fields = append(l.Fields,
		Field{Name: "bytes_received", Off: sockOpsBytesReceived, Size: 8, Read: true},
		Field{Name: "bytes_acked", Off: sockOpsBytesAcked, Size: 8, Read: true},
		Field{Name: "sk", Off: sockOpsSk, Size: 8, Kind: KindFullSocketOrNull, Read: true, Since: sockV54},
		Field{Name: "skb_data", Off: sockOpsSKBData, Size: 8, Kind: KindPacket, Read: true, Since: sockV510},
		Field{Name: "skb_data_end", Off: sockOpsSKBDataEnd, Size: 8, Kind: KindPacketEnd, Read: true, Since: sockV510},
		Field{Name: "skb_len", Off: sockOpsSKBLen, Size: 4, Read: true, Since: sockV510},
		Field{Name: "skb_tcp_flags", Off: sockOpsSKBTCPFlags, Size: 4, Read: true, Narrow: narrow12, Low: true, Since: sockV510},
		Field{Name: "skb_hwtstamp", Off: sockOpsSKBHwtstamp, Size: 8, Read: true, Since: sockV66},
	)
	return l
}

// sockOpsTCPWords names the 32-bit fields of bpf_sock_ops from is_fullsock
// at offset 72 to sk_txhash at offset 164.
var sockOpsTCPWords = [...]string{
	"is_fullsock", "snd_cwnd", "srtt_us", "bpf_sock_ops_cb_flags", "state", "rtt_min",
	"snd_ssthresh", "rcv_nxt", "snd_nxt", "snd_una", "mss_cache", "ecn_flags",
	"rate_delivered", "rate_interval_us", "packets_out", "retrans_out", "total_retrans",
	"segs_in", "data_segs_in", "segs_out", "data_segs_out", "lost_out", "sacked_out", "sk_txhash",
}

// skSKBLayout is the __sk_buff of a BPF_PROG_TYPE_SK_SKB program, the
// stream parser and the stream verdict programs of a socket map. It reads
// the fields that every packet program reads, the packet pointers and the
// control buffer, the socket fields napi_id, family, remote_ip4, local_ip4,
// remote_ip6, local_ip6, remote_port and local_port, and gso_segs (from
// Linux 5.4) and gso_size (from 5.10). It writes priority and tc_index, as
// the kernel lets it on every release from 4.19 to 7.3. Every field but the
// packet pointers and the addresses takes loads of one, two and four bytes;
// the addresses take loads of four bytes (the words of the IPv6 ones), and
// the control buffer loads of eight bytes at 8-byte boundaries too. It
// leaves out mark, which the kernel refuses sk_skb programs on every release
// from 4.19 to 7.3, the sk pointer at offset 168, and the fields that tc and
// cgroup programs have.
var skSKBLayout = newSKSKBLayout()

func newSKSKBLayout() *Layout {
	l := &Layout{Type: progs.TypeSKSKB, Struct: "__sk_buff", Size: skbSize}
	for _, f := range []struct {
		name string
		off  uint32
		kind FieldKind
	}{
		{"len", skbLen, KindScalar}, {"pkt_type", skbPktType, KindScalar},
		{"queue_mapping", skbQueueMapping, KindScalar}, {"protocol", skbProtocol, KindScalar},
		{"vlan_present", skbVlanPresent, KindScalar}, {"vlan_tci", skbVlanTCI, KindScalar},
		{"vlan_proto", skbVlanProto, KindScalar}, {"priority", skbPriority, KindScalar},
		{"ingress_ifindex", skbIngressIfindex, KindScalar}, {"ifindex", skbIfindex, KindScalar},
		{"tc_index", skbTCIndex, KindScalar},
		{"cb", skbCB, KindScalar},
		{"hash", skbHash, KindScalar},
		{"data", skbData, KindPacket}, {"data_end", skbDataEnd, KindPacketEnd},
	} {
		field := Field{Name: f.name, Off: f.off, Size: 4, Kind: f.kind, Read: true,
			Write: f.off == skbPriority || f.off == skbTCIndex}
		if f.kind == KindScalar {
			field.Narrow = narrow12
		}
		if f.name == "cb" {
			field.Size, field.Span = 20, true
		}
		l.Fields = append(l.Fields, field)
	}
	l.Fields = append(l.Fields,
		Field{Name: "napi_id", Off: skbNapiID, Size: 4, Read: true, Narrow: narrow12},
		Field{Name: "family", Off: skbFamily, Size: 4, Read: true, Narrow: narrow12},
		Field{Name: "remote_ip4", Off: skbRemoteIP4, Size: 4, Read: true},
		Field{Name: "local_ip4", Off: skbLocalIP4, Size: 4, Read: true},
		Field{Name: "remote_ip6", Off: skbRemoteIP6, Size: 16, Read: true, Narrow: narrowWord},
		Field{Name: "local_ip6", Off: skbLocalIP6, Size: 16, Read: true, Narrow: narrowWord},
		Field{Name: "remote_port", Off: skbRemotePort, Size: 4, Read: true, Narrow: narrow12},
		Field{Name: "local_port", Off: skbLocalPort, Size: 4, Read: true, Narrow: narrow12},
		Field{Name: "gso_segs", Off: skbGSOSegs, Size: 4, Read: true, Narrow: narrow12, Since: sockV54},
		Field{Name: "gso_size", Off: skbGSOSize, Size: 4, Read: true, Narrow: narrow12, Since: sockV510},
	)
	return l
}

func init() {
	lookups = append(lookups, lookupSockets)
}

// lookupSockets answers for the socket program types. The kernel loads
// sk_skb, sk_msg, sk_reuseport and sock_ops programs with their attach type
// or without one; it loads sk_lookup programs only with theirs.
func lookupSockets(t progs.Type, at progs.AttachType) (*Layout, bool) {
	switch t {
	case progs.TypeSKSKB:
		switch at {
		case 0, progs.AttachSKSKBStreamParser, progs.AttachSKSKBStreamVerdict, progs.AttachSKSKBVerdict:
			return skSKBLayout, true
		}
	case progs.TypeSKMsg:
		if at == 0 || at == progs.AttachSKMsgVerdict {
			return skMsgLayout, true
		}
	case progs.TypeSKReuseport:
		if at == 0 || at == progs.AttachSKReuseportSelect || at == progs.AttachSKReuseportSelectOrMigrate {
			return reuseportLayout, true
		}
	case progs.TypeSKLookup:
		if at == progs.AttachSKLookup {
			return lookupLayout, true
		}
	case progs.TypeSockOps:
		if at == 0 || at == progs.AttachCgroupSockOps {
			return sockOpsLayout, true
		}
	}
	return nil, false
}
