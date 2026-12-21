package ctx

import (
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestSocketLayoutAccess checks the accesses that the verifier oracle gave a
// verdict on, and the ones that follow from them, against the socket program
// layouts. The cases named after a selftest are cells of the oracle: the
// kernel took or refused the access on every release from 4.19 to 7.3 unless
// a release is given.
func TestSocketLayoutAccess(t *testing.T) {
	v := func(major, minor uint16) bpf.KernelVersion { return bpf.KernelVersion{Major: major, Minor: minor} }
	for _, tc := range []struct {
		name  string
		typ   progs.Type
		at    progs.AttachType
		off   uint32
		size  uint32
		write bool
		kern  bpf.KernelVersion
		kind  FieldKind
		ok    bool
	}{
		{name: "sk_msg family", typ: progs.TypeSKMsg, off: 16, size: 4, ok: true},
		{name: "sk_msg remote_ip4", typ: progs.TypeSKMsg, off: 20, size: 4, ok: true},
		{name: "sk_msg local_ip4", typ: progs.TypeSKMsg, off: 24, size: 4, ok: true},
		{name: "sk_msg remote_ip6 word", typ: progs.TypeSKMsg, off: 40, size: 4, ok: true},
		{name: "sk_msg local_ip6 word", typ: progs.TypeSKMsg, off: 56, size: 4, ok: true},
		{name: "sk_msg remote_port", typ: progs.TypeSKMsg, off: 60, size: 4, ok: true},
		{name: "sk_msg local_port", typ: progs.TypeSKMsg, off: 64, size: 4, ok: true},
		{name: "sk_msg size", typ: progs.TypeSKMsg, off: 68, size: 4, kern: v(5, 4), ok: true},
		{name: "sk_msg size on 4.19", typ: progs.TypeSKMsg, off: 68, size: 4, kern: v(4, 19)},
		{name: "sk_msg data", typ: progs.TypeSKMsg, off: 0, size: 8, kind: KindPacket, ok: true},
		{name: "sk_msg data_end", typ: progs.TypeSKMsg, off: 8, size: 8, kind: KindPacketEnd, ok: true},
		{name: "sk_msg data half", typ: progs.TypeSKMsg, off: 0, size: 4},
		{name: "of_size_in_sk_msg", typ: progs.TypeSKMsg, off: 68, size: 8},
		{name: "past_end_of_sk_msg", typ: progs.TypeSKMsg, off: 72, size: 4},
		{name: "read_offset_in_sk_msg", typ: progs.TypeSKMsg, off: 17, size: 4},
		{name: "sk_msg write", typ: progs.TypeSKMsg, off: 16, size: 4, write: true},
		{name: "sk_msg verdict hook", typ: progs.TypeSKMsg, at: progs.AttachSKMsgVerdict, off: 16, size: 4, ok: true},

		{name: "sk_skb vlan_proto", typ: progs.TypeSKSKB, off: 28, size: 4, ok: true},
		{name: "sk_skb mark", typ: progs.TypeSKSKB, off: 8, size: 4},
		{name: "sk_skb priority", typ: progs.TypeSKSKB, off: 32, size: 4, ok: true},
		{name: "sk_skb ingress_ifindex", typ: progs.TypeSKSKB, off: 36, size: 4, ok: true},
		{name: "sk_skb ifindex", typ: progs.TypeSKSKB, off: 40, size: 4, ok: true},
		{name: "sk_skb tc_index", typ: progs.TypeSKSKB, off: 44, size: 4, ok: true},
		{name: "sk_skb cb[2]", typ: progs.TypeSKSKB, off: 56, size: 4, ok: true},
		{name: "sk_skb data", typ: progs.TypeSKSKB, off: 76, size: 4, kind: KindPacket, ok: true},
		{name: "sk_skb data_end", typ: progs.TypeSKSKB, off: 80, size: 4, kind: KindPacketEnd, ok: true},
		{name: "sk_skb data_meta", typ: progs.TypeSKSKB, off: 140, size: 4},
		{name: "sk_skb tc_classid", typ: progs.TypeSKSKB, off: 72, size: 4},
		{name: "sk_skb store", typ: progs.TypeSKSKB, off: 48, size: 4, write: true},
		{name: "sk_skb store priority", typ: progs.TypeSKSKB, off: 32, size: 4, write: true, ok: true},
		{name: "sk_skb store tc_index", typ: progs.TypeSKSKB, off: 44, size: 4, write: true, ok: true},
		{name: "sk_skb store len", typ: progs.TypeSKSKB, off: 0, size: 4, write: true},
		{name: "sk_skb stream parser", typ: progs.TypeSKSKB, at: progs.AttachSKSKBStreamParser, off: 0, size: 4, ok: true},
		{name: "sk_skb verdict", typ: progs.TypeSKSKB, at: progs.AttachSKSKBVerdict, off: 0, size: 4, ok: true},
		{name: "sk_skb len byte", typ: progs.TypeSKSKB, off: 3, size: 1, kern: v(4, 19), ok: true},
		{name: "sk_skb len byte on 7.3", typ: progs.TypeSKSKB, off: 3, size: 1, kern: v(7, 3), ok: true},
		{name: "sk_skb len half", typ: progs.TypeSKSKB, off: 2, size: 2, ok: true},
		{name: "sk_skb pkt_type half", typ: progs.TypeSKSKB, off: 6, size: 2, ok: true},
		{name: "sk_skb queue_mapping byte", typ: progs.TypeSKSKB, off: 13, size: 1, ok: true},
		{name: "sk_skb protocol half", typ: progs.TypeSKSKB, off: 18, size: 2, ok: true},
		{name: "sk_skb vlan_present byte", typ: progs.TypeSKSKB, off: 23, size: 1, ok: true},
		{name: "sk_skb vlan_tci half", typ: progs.TypeSKSKB, off: 24, size: 2, ok: true},
		{name: "sk_skb vlan_proto byte", typ: progs.TypeSKSKB, off: 30, size: 1, ok: true},
		{name: "sk_skb priority half", typ: progs.TypeSKSKB, off: 34, size: 2, ok: true},
		{name: "sk_skb ingress_ifindex byte", typ: progs.TypeSKSKB, off: 37, size: 1, ok: true},
		{name: "sk_skb ifindex half", typ: progs.TypeSKSKB, off: 42, size: 2, ok: true},
		{name: "sk_skb tc_index byte", typ: progs.TypeSKSKB, off: 47, size: 1, ok: true},
		{name: "sk_skb cb[0] byte", typ: progs.TypeSKSKB, off: 51, size: 1, ok: true},
		{name: "sk_skb cb[1] half", typ: progs.TypeSKSKB, off: 54, size: 2, ok: true},
		{name: "sk_skb cb[4] byte", typ: progs.TypeSKSKB, off: 67, size: 1, ok: true},
		{name: "sk_skb cb[0] double", typ: progs.TypeSKSKB, off: 48, size: 8, ok: true},
		{name: "sk_skb cb[2] double", typ: progs.TypeSKSKB, off: 56, size: 8, ok: true},
		{name: "sk_skb cb unaligned double", typ: progs.TypeSKSKB, off: 52, size: 8},
		{name: "sk_skb cb[4] double", typ: progs.TypeSKSKB, off: 64, size: 8},
		{name: "sk_skb hash byte", typ: progs.TypeSKSKB, off: 70, size: 1, ok: true},
		{name: "sk_skb hash half", typ: progs.TypeSKSKB, off: 68, size: 2, ok: true},
		{name: "sk_skb mark byte", typ: progs.TypeSKSKB, off: 8, size: 1},
		{name: "sk_skb mark half", typ: progs.TypeSKSKB, off: 8, size: 2},
		{name: "sk_skb data byte", typ: progs.TypeSKSKB, off: 76, size: 1},
		{name: "sk_skb data_end half", typ: progs.TypeSKSKB, off: 80, size: 2},
		{name: "sk_skb len double", typ: progs.TypeSKSKB, off: 0, size: 8},
		{name: "sk_skb priority byte store", typ: progs.TypeSKSKB, off: 32, size: 1, write: true},
		{name: "sk_skb cb[0] word store", typ: progs.TypeSKSKB, off: 48, size: 4, write: true},
		{name: "sk_skb cb double store", typ: progs.TypeSKSKB, off: 48, size: 8, write: true},

		{name: "sk_skb napi_id", typ: progs.TypeSKSKB, off: 84, size: 4, kern: v(4, 19), ok: true},
		{name: "sk_skb napi_id byte", typ: progs.TypeSKSKB, off: 87, size: 1, kern: v(4, 19), ok: true},
		{name: "sk_skb napi_id half", typ: progs.TypeSKSKB, off: 86, size: 2, ok: true},
		{name: "sk_skb family", typ: progs.TypeSKSKB, off: 88, size: 4, kern: v(7, 3), ok: true},
		{name: "sk_skb family byte", typ: progs.TypeSKSKB, off: 91, size: 1, ok: true},
		{name: "sk_skb family half", typ: progs.TypeSKSKB, off: 90, size: 2, ok: true},
		{name: "sk_skb remote_ip4", typ: progs.TypeSKSKB, off: 92, size: 4, kern: v(4, 19), ok: true},
		{name: "sk_skb remote_ip4 byte", typ: progs.TypeSKSKB, off: 92, size: 1},
		{name: "sk_skb remote_ip4 half", typ: progs.TypeSKSKB, off: 94, size: 2},
		{name: "sk_skb local_ip4", typ: progs.TypeSKSKB, off: 96, size: 4, ok: true},
		{name: "sk_skb local_ip4 byte", typ: progs.TypeSKSKB, off: 99, size: 1},
		{name: "sk_skb remote_ip6[0]", typ: progs.TypeSKSKB, off: 100, size: 4, ok: true},
		{name: "sk_skb remote_ip6[3]", typ: progs.TypeSKSKB, off: 112, size: 4, ok: true},
		{name: "sk_skb remote_ip6 half", typ: progs.TypeSKSKB, off: 102, size: 2},
		{name: "sk_skb remote_ip6 double", typ: progs.TypeSKSKB, off: 104, size: 8},
		{name: "sk_skb local_ip6[0]", typ: progs.TypeSKSKB, off: 116, size: 4, ok: true},
		{name: "sk_skb local_ip6[3]", typ: progs.TypeSKSKB, off: 128, size: 4, ok: true},
		{name: "sk_skb local_ip6 byte", typ: progs.TypeSKSKB, off: 119, size: 1},
		{name: "sk_skb remote_port", typ: progs.TypeSKSKB, off: 132, size: 4, ok: true},
		{name: "sk_skb remote_port byte", typ: progs.TypeSKSKB, off: 135, size: 1, ok: true},
		{name: "sk_skb remote_port half", typ: progs.TypeSKSKB, off: 134, size: 2, ok: true},
		{name: "sk_skb local_port", typ: progs.TypeSKSKB, off: 136, size: 4, ok: true},
		{name: "sk_skb local_port byte", typ: progs.TypeSKSKB, off: 139, size: 1, kern: v(4, 19), ok: true},
		{name: "sk_skb local_port half", typ: progs.TypeSKSKB, off: 138, size: 2, ok: true},
		{name: "sk_skb ports double", typ: progs.TypeSKSKB, off: 132, size: 8},
		{name: "sk_skb napi_id and family double", typ: progs.TypeSKSKB, off: 84, size: 8},
		{name: "sk_skb data_meta again", typ: progs.TypeSKSKB, off: 140, size: 4},
		{name: "sk_skb gso_segs", typ: progs.TypeSKSKB, off: 164, size: 4, kern: v(5, 4), ok: true},
		{name: "sk_skb gso_segs byte", typ: progs.TypeSKSKB, off: 167, size: 1, kern: v(7, 3), ok: true},
		{name: "sk_skb gso_segs half", typ: progs.TypeSKSKB, off: 166, size: 2, kern: v(5, 10), ok: true},
		{name: "sk_skb gso_segs on 4.19", typ: progs.TypeSKSKB, off: 164, size: 4, kern: v(4, 19)},
		{name: "sk_skb gso_segs byte on 4.19", typ: progs.TypeSKSKB, off: 164, size: 1, kern: v(4, 19)},
		{name: "sk_skb gso_size", typ: progs.TypeSKSKB, off: 176, size: 4, kern: v(5, 10), ok: true},
		{name: "sk_skb gso_size half", typ: progs.TypeSKSKB, off: 178, size: 2, kern: v(7, 3), ok: true},
		{name: "sk_skb gso_size byte", typ: progs.TypeSKSKB, off: 179, size: 1, kern: v(6, 1), ok: true},
		{name: "sk_skb gso_size on 5.4", typ: progs.TypeSKSKB, off: 176, size: 4, kern: v(5, 4)},
		{name: "sk_skb gso_size byte on 5.4", typ: progs.TypeSKSKB, off: 176, size: 1, kern: v(5, 4)},
		{name: "sk_skb sk", typ: progs.TypeSKSKB, off: 168, size: 8, kern: v(7, 3)},
		{name: "sk_skb tstamp_type", typ: progs.TypeSKSKB, off: 180, size: 1, kern: v(7, 3)},
		{name: "sk_skb hwtstamp", typ: progs.TypeSKSKB, off: 184, size: 8, kern: v(7, 3)},
		{name: "sk_skb family store", typ: progs.TypeSKSKB, off: 88, size: 4, write: true},
		{name: "sk_skb local_port store", typ: progs.TypeSKSKB, off: 136, size: 4, write: true},
		{name: "sk_skb gso_segs store", typ: progs.TypeSKSKB, off: 164, size: 4, write: true, kern: v(7, 3)},

		{name: "reuseport len", typ: progs.TypeSKReuseport, off: 16, size: 4, ok: true},
		{name: "reuseport hash", typ: progs.TypeSKReuseport, off: 32, size: 4, ok: true},
		{name: "reuseport data", typ: progs.TypeSKReuseport, off: 0, size: 8, kind: KindPacket, ok: true},
		{name: "reuseport data_end", typ: progs.TypeSKReuseport, off: 8, size: 8, kind: KindPacketEnd, ok: true},
		{name: "padding_ctx_access_sk_reuseport_md", typ: progs.TypeSKReuseport, off: 36, size: 4},
		{name: "reuseport sk on 5.15", typ: progs.TypeSKReuseport, at: progs.AttachSKReuseportSelect, off: 40, size: 8,
			kern: v(5, 15), kind: KindSocket, ok: true},
		{name: "reuseport sk on 5.10", typ: progs.TypeSKReuseport, at: progs.AttachSKReuseportSelect, off: 40, size: 8,
			kern: v(5, 10)},
		{name: "reuseport sk, narrow", typ: progs.TypeSKReuseport, off: 40, size: 4},
		{name: "reuseport store", typ: progs.TypeSKReuseport, off: 16, size: 4, write: true},
		{name: "reuseport len byte", typ: progs.TypeSKReuseport, off: 19, size: 1, kern: v(4, 19), ok: true},
		{name: "reuseport len half", typ: progs.TypeSKReuseport, off: 18, size: 2, kern: v(7, 3), ok: true},
		{name: "reuseport eth_protocol half", typ: progs.TypeSKReuseport, off: 22, size: 2, ok: true},
		{name: "reuseport eth_protocol byte", typ: progs.TypeSKReuseport, off: 20, size: 1},
		{name: "reuseport ip_protocol byte", typ: progs.TypeSKReuseport, off: 25, size: 1, ok: true},
		{name: "reuseport ip_protocol half", typ: progs.TypeSKReuseport, off: 26, size: 2, ok: true},
		{name: "reuseport bind_inany byte", typ: progs.TypeSKReuseport, off: 31, size: 1, ok: true},
		{name: "reuseport bind_inany half", typ: progs.TypeSKReuseport, off: 28, size: 2, ok: true},
		{name: "reuseport hash byte", typ: progs.TypeSKReuseport, off: 32, size: 1},
		{name: "reuseport hash half", typ: progs.TypeSKReuseport, off: 34, size: 2},
		{name: "reuseport padding half", typ: progs.TypeSKReuseport, off: 36, size: 2},
		{name: "reuseport len byte store", typ: progs.TypeSKReuseport, off: 16, size: 1, write: true},

		{name: "sk_lookup sk", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 0, size: 8, kind: KindFullSocketOrNull, ok: true},
		{name: "sk_lookup sk narrow", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 0, size: 4},
		{name: "sk_lookup remote_port", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 36, size: 4, ok: true},
		{name: "padding_ctx_access_bpf_sk_lookup", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 38, size: 2, ok: true},
		{name: "sk_lookup local_port", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 60, size: 4, ok: true},
		{name: "sk_lookup tail padding", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 68, size: 4},
		{name: "sk_lookup past the end", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 72, size: 4},
		{name: "sk_lookup ingress_ifindex", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 64, size: 4, kern: v(6, 1), ok: true},
		{name: "sk_lookup ingress_ifindex on any release", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 64, size: 4, ok: true},
		{name: "sk_lookup ingress_ifindex on 5.15", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 64, size: 4, kern: v(5, 15)},
		{name: "sk_lookup ingress_ifindex byte", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 67, size: 1, kern: v(6, 1), ok: true},
		{name: "sk_lookup ingress_ifindex half", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 66, size: 2, kern: v(7, 3), ok: true},
		{name: "sk_lookup ingress_ifindex byte on 5.15", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 65, size: 1, kern: v(5, 15)},
		{name: "sk_lookup ingress_ifindex double", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 64, size: 8},
		{name: "sk_lookup ingress_ifindex store", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 64, size: 4, write: true},
		{name: "sk_lookup store", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 8, size: 4, write: true},
		{name: "sk_lookup family byte", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 11, size: 1, kern: v(5, 10), ok: true},
		{name: "sk_lookup family half", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 10, size: 2, kern: v(7, 3), ok: true},
		{name: "sk_lookup protocol byte", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 13, size: 1, ok: true},
		{name: "sk_lookup protocol half", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 14, size: 2, ok: true},
		{name: "sk_lookup remote_ip4 byte", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 19, size: 1, ok: true},
		{name: "sk_lookup remote_ip4 half", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 18, size: 2, ok: true},
		{name: "sk_lookup remote_ip6 byte", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 35, size: 1, ok: true},
		{name: "sk_lookup remote_ip6 half", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 34, size: 2, ok: true},
		{name: "sk_lookup remote_ip6 word", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 32, size: 4, ok: true},
		{name: "sk_lookup remote_ip6 double", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 24, size: 8},
		{name: "sk_lookup remote_port byte", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 39, size: 1, ok: true},
		{name: "sk_lookup remote_port half", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 36, size: 2, ok: true},
		{name: "sk_lookup local_ip4 byte", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 43, size: 1, ok: true},
		{name: "sk_lookup local_ip4 half", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 42, size: 2, ok: true},
		{name: "sk_lookup local_ip6 byte", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 59, size: 1, ok: true},
		{name: "sk_lookup local_ip6 half", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 58, size: 2, ok: true},
		{name: "sk_lookup local_port byte", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 63, size: 1, ok: true},
		{name: "sk_lookup local_port half", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 62, size: 2, ok: true},
		{name: "sk_lookup sk byte", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 0, size: 1},
		{name: "sk_lookup family byte store", typ: progs.TypeSKLookup, at: progs.AttachSKLookup, off: 8, size: 1, write: true},

		{name: "sock_ops op", typ: progs.TypeSockOps, off: 0, size: 4, ok: true},
		{name: "sock_ops args[3]", typ: progs.TypeSockOps, off: 16, size: 4, ok: true},
		{name: "sock_ops local_ip6 word", typ: progs.TypeSockOps, off: 60, size: 4, ok: true},
		{name: "sock_ops sk_txhash", typ: progs.TypeSockOps, off: 164, size: 4, ok: true},
		{name: "sock_ops bytes_received", typ: progs.TypeSockOps, off: 168, size: 8, kern: v(4, 19), ok: true},
		{name: "sock_ops bytes_received narrow", typ: progs.TypeSockOps, off: 168, size: 4},
		{name: "sock_ops sk", typ: progs.TypeSockOps, off: 184, size: 8, kern: v(5, 4), kind: KindFullSocketOrNull, ok: true},
		{name: "sock_ops sk on 4.19", typ: progs.TypeSockOps, off: 184, size: 8, kern: v(4, 19)},
		{name: "invalid_narrow_loadbpf_sock_opssk", typ: progs.TypeSockOps, off: 188, size: 4},
		{name: "invalid_narrow_loadbpf_sock_opsskb_data", typ: progs.TypeSockOps, off: 196, size: 4},
		{name: "invalid_narrow_loadbpf_sock_opsskb_data_end", typ: progs.TypeSockOps, off: 204, size: 4},
		{name: "invalid_narrow_loadbpf_sock_opsskb_hwtstamp", typ: progs.TypeSockOps, off: 220, size: 4},
		{name: "sock_ops args[0] store", typ: progs.TypeSockOps, off: 4, size: 4, write: true, ok: true},
		{name: "sock_ops args[0] store on 4.19", typ: progs.TypeSockOps, off: 4, size: 4, write: true, kern: v(4, 19), ok: true},
		{name: "sock_ops args[0] store on 7.3", typ: progs.TypeSockOps, off: 4, size: 4, write: true, kern: v(7, 3), ok: true},
		{name: "sock_ops args[1] store", typ: progs.TypeSockOps, off: 8, size: 4, write: true},
		{name: "sock_ops args[3] store", typ: progs.TypeSockOps, off: 16, size: 4, write: true},
		{name: "sock_ops args[0] byte store", typ: progs.TypeSockOps, off: 4, size: 1, write: true},
		{name: "sock_ops args[0] double store", typ: progs.TypeSockOps, off: 4, size: 8, write: true},
		{name: "sock_ops sk_txhash store", typ: progs.TypeSockOps, off: 164, size: 4, write: true, kern: v(4, 19), ok: true},
		{name: "sock_ops sk_txhash store on 7.3", typ: progs.TypeSockOps, off: 164, size: 4, write: true, kern: v(7, 3), ok: true},
		{name: "sock_ops sk_txhash half store", typ: progs.TypeSockOps, off: 164, size: 2, write: true},
		{name: "sock_ops op store", typ: progs.TypeSockOps, off: 0, size: 4, write: true},
		{name: "sock_ops snd_cwnd store", typ: progs.TypeSockOps, off: 76, size: 4, write: true},
		{name: "sock_ops bytes_acked store", typ: progs.TypeSockOps, off: 176, size: 8, write: true},
		{name: "sock_ops skb_len", typ: progs.TypeSockOps, off: 208, size: 4, kern: v(5, 10), ok: true},
		{name: "sock_ops skb_len on 7.3", typ: progs.TypeSockOps, off: 208, size: 4, kern: v(7, 3), ok: true},
		{name: "sock_ops skb_len on 5.4", typ: progs.TypeSockOps, off: 208, size: 4, kern: v(5, 4)},
		{name: "sock_ops skb_len byte", typ: progs.TypeSockOps, off: 208, size: 1, kern: v(7, 3)},
		{name: "sock_ops skb_len store", typ: progs.TypeSockOps, off: 208, size: 4, write: true, kern: v(7, 3)},
		{name: "sock_ops skb_tcp_flags", typ: progs.TypeSockOps, off: 212, size: 4, kern: v(5, 10), ok: true},
		{name: "sock_ops skb_tcp_flags byte", typ: progs.TypeSockOps, off: 212, size: 1, kern: v(5, 10), ok: true},
		{name: "sock_ops skb_tcp_flags half", typ: progs.TypeSockOps, off: 212, size: 2, kern: v(7, 3), ok: true},
		{name: "sock_ops skb_tcp_flags second byte", typ: progs.TypeSockOps, off: 213, size: 1, kern: v(7, 3)},
		{name: "sock_ops skb_tcp_flags upper half", typ: progs.TypeSockOps, off: 214, size: 2, kern: v(7, 3)},
		{name: "sock_ops skb_tcp_flags on 5.4", typ: progs.TypeSockOps, off: 212, size: 4, kern: v(5, 4)},
		{name: "sock_ops skb_tcp_flags byte on 5.4", typ: progs.TypeSockOps, off: 212, size: 1, kern: v(5, 4)},
		{name: "sock_ops skb_hwtstamp", typ: progs.TypeSockOps, off: 216, size: 8, kern: v(6, 6), ok: true},
		{name: "sock_ops skb_hwtstamp on 7.3", typ: progs.TypeSockOps, off: 216, size: 8, kern: v(7, 3), ok: true},
		{name: "sock_ops skb_hwtstamp on 6.1", typ: progs.TypeSockOps, off: 216, size: 8, kern: v(6, 1)},
		{name: "sock_ops skb_hwtstamp word", typ: progs.TypeSockOps, off: 216, size: 4, kern: v(7, 3)},
		{name: "sock_ops skb_data", typ: progs.TypeSockOps, off: 192, size: 8, kern: v(5, 10), kind: KindPacket, ok: true},
		{name: "sock_ops skb_data_end", typ: progs.TypeSockOps, off: 200, size: 8, kern: v(5, 10), kind: KindPacketEnd, ok: true},
		{name: "sock_ops skb_data on 5.4", typ: progs.TypeSockOps, off: 192, size: 8, kern: v(5, 4)},
		{name: "sock_ops skb_data_end on 5.4", typ: progs.TypeSockOps, off: 200, size: 8, kern: v(5, 4)},
		{name: "sock_ops skb_data store", typ: progs.TypeSockOps, off: 192, size: 8, kern: v(7, 3), write: true},
		{name: "sk_msg sk", typ: progs.TypeSKMsg, off: 72, size: 8, kern: v(5, 10), kind: KindSocket, ok: true},
		{name: "sk_msg sk on 5.4", typ: progs.TypeSKMsg, off: 72, size: 8, kern: v(5, 4)},
		{name: "sk_msg sk half", typ: progs.TypeSKMsg, off: 72, size: 4, kern: v(7, 3)},
		{name: "sk_reuseport migrating_sk", typ: progs.TypeSKReuseport, off: 48, size: 8, kern: v(5, 15), kind: KindSocketOrNull, ok: true},
		{name: "sk_reuseport migrating_sk on 5.10", typ: progs.TypeSKReuseport, off: 48, size: 8, kern: v(5, 10)},
		{name: "sk_reuseport migrating_sk half", typ: progs.TypeSKReuseport, off: 48, size: 4, kern: v(7, 3)},
		{name: "sock_ops op byte", typ: progs.TypeSockOps, off: 0, size: 1},
		{name: "sock_ops sk_txhash half", typ: progs.TypeSockOps, off: 164, size: 2},
		{name: "sock_ops cgroup hook", typ: progs.TypeSockOps, at: progs.AttachCgroupSockOps, off: 0, size: 4, ok: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, found := Lookup(tc.typ, tc.at)
			if !found {
				t.Fatalf("no layout for %v at %v", tc.typ, tc.at)
			}
			f, err := l.Access(tc.off, tc.size, tc.write, tc.kern)
			if (err == nil) != tc.ok {
				t.Fatalf("Access(%d, %d, %v) = %v, want ok=%v", tc.off, tc.size, tc.write, err, tc.ok)
			}
			if tc.ok && f.Kind != tc.kind {
				t.Errorf("kind %v, want %v", f.Kind, tc.kind)
			}
		})
	}
}

// TestSocketLayoutHooks checks which attach types the socket layouts answer
// for.
func TestSocketLayoutHooks(t *testing.T) {
	for _, tc := range []struct {
		typ progs.Type
		at  progs.AttachType
		ok  bool
	}{
		{progs.TypeSKSKB, 0, true},
		{progs.TypeSKSKB, progs.AttachSKSKBStreamParser, true},
		{progs.TypeSKSKB, progs.AttachSKSKBStreamVerdict, true},
		{progs.TypeSKSKB, progs.AttachSKSKBVerdict, true},
		{progs.TypeSKSKB, progs.AttachCgroupSysctl, false},
		{progs.TypeSKMsg, 0, true},
		{progs.TypeSKMsg, progs.AttachSKMsgVerdict, true},
		{progs.TypeSKMsg, progs.AttachSKSKBVerdict, false},
		{progs.TypeSKReuseport, 0, true},
		{progs.TypeSKReuseport, progs.AttachSKReuseportSelect, true},
		{progs.TypeSKReuseport, progs.AttachSKReuseportSelectOrMigrate, true},
		{progs.TypeSKReuseport, progs.AttachSKLookup, false},
		{progs.TypeSKLookup, 0, false},
		{progs.TypeSKLookup, progs.AttachSKLookup, true},
		{progs.TypeSockOps, 0, true},
		{progs.TypeSockOps, progs.AttachCgroupSockOps, true},
		{progs.TypeSockOps, progs.AttachSKMsgVerdict, false},
	} {
		if _, ok := Lookup(tc.typ, tc.at); ok != tc.ok {
			t.Errorf("Lookup(%v, %v) = %v, want %v", tc.typ, tc.at, ok, tc.ok)
		}
	}
}

// TestSockOpsStoreImm checks the stores of an immediate that sock_ops
// programs make: the kernel takes them from Linux 6.6, for the fields that a
// register store may write.
func TestSockOpsStoreImm(t *testing.T) {
	v := func(major, minor uint16) bpf.KernelVersion { return bpf.KernelVersion{Major: major, Minor: minor} }
	l, _ := Lookup(progs.TypeSockOps, 0)
	for _, tc := range []struct {
		off  uint32
		kern bpf.KernelVersion
		ok   bool
	}{
		{4, v(6, 6), true}, {4, v(7, 3), true}, {4, v(6, 1), false}, {4, v(4, 19), false},
		{164, v(6, 6), true}, {164, v(7, 3), true}, {164, v(6, 1), false},
		{8, v(7, 3), false}, {72, v(7, 3), false},
	} {
		_, err := l.AccessImm(tc.off, 4, tc.kern)
		if (err == nil) != tc.ok {
			t.Errorf("AccessImm(%d, 4) on %v = %v, want ok=%v", tc.off, tc.kern, err, tc.ok)
		}
	}
}

// TestSockOpsWords checks that the 32-bit fields of bpf_sock_ops run from
// is_fullsock to sk_txhash without a gap.
func TestSockOpsWords(t *testing.T) {
	if got, want := sockOpsIsFullsock+4*uint32(len(sockOpsTCPWords)), uint32(sockOpsBytesReceived); got != want {
		t.Fatalf("the words end at %d, bytes_received is at %d", got, want)
	}
	if f, ok := sockOpsLayout.FieldAt(sockOpsSkTxhash); !ok || f.Name != "sk_txhash" {
		t.Errorf("field at %d is %q", sockOpsSkTxhash, f.Name)
	}
}
