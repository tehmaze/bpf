package ctx

import (
	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// Offsets of the fields of struct __sk_buff (include/uapi/linux/bpf.h).
const (
	skbLen            = 0
	skbPktType        = 4
	skbMark           = 8
	skbQueueMapping   = 12
	skbProtocol       = 16
	skbVlanPresent    = 20
	skbVlanTCI        = 24
	skbVlanProto      = 28
	skbPriority       = 32
	skbIngressIfindex = 36
	skbIfindex        = 40
	skbTCIndex        = 44
	skbCB             = 48
	skbHash           = 68
	skbTCClassid      = 72
	skbData           = 76
	skbDataEnd        = 80
	skbNapiID         = 84
	skbFamily         = 88
	skbRemoteIP4      = 92
	skbLocalIP4       = 96
	skbRemoteIP6      = 100
	skbLocalIP6       = 116
	skbRemotePort     = 132
	skbLocalPort      = 136
	skbDataMeta       = 140
	skbFlowKeys       = 144
	skbTstamp         = 152
	skbWireLen        = 160
	skbGSOSegs        = 164
	skbSk             = 168
	skbGSOSize        = 176
	skbTstampType     = 180
	skbHwtstamp       = 184
	skbSize           = 192
)

// Releases that added fields to __sk_buff, from the uapi header
// of each release (v4.19 to v7.3).
var (
	skbV54  = bpf.KernelVersion{Major: 5, Minor: 4}
	skbV50  = bpf.KernelVersion{Major: 5, Minor: 0}
	skbV51  = bpf.KernelVersion{Major: 5, Minor: 1}
	skbV57  = bpf.KernelVersion{Major: 5, Minor: 7}
	skbV516 = bpf.KernelVersion{Major: 5, Minor: 16}
	skbV518 = bpf.KernelVersion{Major: 5, Minor: 18}
)

// Access flags of a __sk_buff field for one program type.
const (
	accNO = iota // the program type cannot touch the field
	accRO        // load only
	accRW        // load and store
)

// skbRow is one field of __sk_buff and what each program type may do with
// it. The columns follow the is_valid_access callbacks of the kernel:
// sk_filter_is_valid_access (socket filters), tc_cls_act_is_valid_access
// (tc classifiers and actions), cg_skb_is_valid_access (cgroup skb),
// lwt_is_valid_access (lwt_in, lwt_out and lwt_xmit) and the common
// bpf_skb_is_valid_access behind them.
type skbRow struct {
	name      string
	off, size uint32
	kind      FieldKind
	narrow    uint8
	span      bool
	since     bpf.KernelVersion

	// sock, tc, cgroup and lwt are the access of socket filters, tc
	// programs, cgroup skb programs and lightweight tunnel programs.
	sock, tc, cgroup, lwt int

	// cgSince is the release where cgroup skb programs got the field
	// (since is the release of the field itself), cgWrSince where they
	// got the right to store to it, tcWrSince the same for tc programs.
	// The first release with the access that the oracle saw is recorded;
	// the previous release tested refused it.
	cgSince, cgWrSince, tcWrSince bpf.KernelVersion
}

const (
	narrow12   = 1<<1 | 1<<2 // narrow loads of one and two bytes
	narrowWord = 1 << 4      // four-byte words of a larger field
)

// skbRows lists the accessible fields. Bytes between them (the padding
// after tstamp_type) and flow_keys, which only the flow dissector reaches,
// are not accessible to these program types.
//
// The table was checked against Linux 4.19, 5.4, 5.10, 5.15, 6.1, 6.6, 6.12,
// 6.18, 6.19 and 7.0 to 7.3 by
// internal/harness/loadcheck/ctx_access_linux_test.go. Where an access
// changed between two of them, the newer release is recorded, since no
// kernels were tested in between (4.20 to 5.3, 5.11 to 5.14, 5.16 to 6.0,
// 6.2 to 6.5): cgroup skb programs got data, data_end, family..local_port
// and the right to store mark and priority by 5.4 (4.19 refuses them), and
// tc programs got the right to store queue_mapping by 5.4. tstamp_type is
// only readable by tc programs from 6.1 on; whether 5.18 and 5.19 let the
// others read it is not known.
var skbRows = []skbRow{
	{name: "len", off: skbLen, size: 4, narrow: narrow12, sock: accRO, tc: accRO, cgroup: accRO, lwt: accRO},
	{name: "pkt_type", off: skbPktType, size: 4, narrow: narrow12, sock: accRO, tc: accRO, cgroup: accRO, lwt: accRO},
	{name: "mark", off: skbMark, size: 4, narrow: narrow12, sock: accRO, tc: accRW, cgroup: accRW, cgWrSince: skbV54, lwt: accRW},
	{name: "queue_mapping", off: skbQueueMapping, size: 4, narrow: narrow12, sock: accRO, tc: accRW, cgroup: accRO, tcWrSince: skbV54, lwt: accRO},
	{name: "protocol", off: skbProtocol, size: 4, narrow: narrow12, sock: accRO, tc: accRO, cgroup: accRO, lwt: accRO},
	{name: "vlan_present", off: skbVlanPresent, size: 4, narrow: narrow12, sock: accRO, tc: accRO, cgroup: accRO, lwt: accRO},
	{name: "vlan_tci", off: skbVlanTCI, size: 4, narrow: narrow12, sock: accRO, tc: accRO, cgroup: accRO, lwt: accRO},
	{name: "vlan_proto", off: skbVlanProto, size: 4, narrow: narrow12, sock: accRO, tc: accRO, cgroup: accRO, lwt: accRO},
	{name: "priority", off: skbPriority, size: 4, narrow: narrow12, sock: accRO, tc: accRW, cgroup: accRW, cgWrSince: skbV54, lwt: accRW},
	{name: "ingress_ifindex", off: skbIngressIfindex, size: 4, narrow: narrow12, sock: accRO, tc: accRO, cgroup: accRO, lwt: accRO},
	{name: "ifindex", off: skbIfindex, size: 4, narrow: narrow12, sock: accRO, tc: accRO, cgroup: accRO, lwt: accRO},
	{name: "tc_index", off: skbTCIndex, size: 4, narrow: narrow12, sock: accRO, tc: accRW, cgroup: accRO, lwt: accRO},
	{name: "cb", off: skbCB, size: 20, span: true, sock: accRW, tc: accRW, cgroup: accRW, lwt: accRW},
	{name: "hash", off: skbHash, size: 4, narrow: narrow12, sock: accRO, tc: accRO, cgroup: accRO, lwt: accRO},
	{name: "tc_classid", off: skbTCClassid, size: 4, narrow: narrow12, tc: accRW},
	{name: "data", off: skbData, size: 4, kind: KindPacket, tc: accRO, cgroup: accRO, cgSince: skbV54, lwt: accRO},
	{name: "data_end", off: skbDataEnd, size: 4, kind: KindPacketEnd, tc: accRO, cgroup: accRO, cgSince: skbV54, lwt: accRO},
	{name: "napi_id", off: skbNapiID, size: 4, narrow: narrow12, sock: accRO, tc: accRO, cgroup: accRO, lwt: accRO},
	{name: "family", off: skbFamily, size: 4, narrow: narrow12, cgroup: accRO, cgSince: skbV54},
	{name: "remote_ip4", off: skbRemoteIP4, size: 4, cgroup: accRO, cgSince: skbV54},
	{name: "local_ip4", off: skbLocalIP4, size: 4, cgroup: accRO, cgSince: skbV54},
	{name: "remote_ip6", off: skbRemoteIP6, size: 16, narrow: narrowWord, cgroup: accRO, cgSince: skbV54},
	{name: "local_ip6", off: skbLocalIP6, size: 16, narrow: narrowWord, cgroup: accRO, cgSince: skbV54},
	{name: "remote_port", off: skbRemotePort, size: 4, narrow: narrow12, cgroup: accRO, cgSince: skbV54},
	{name: "local_port", off: skbLocalPort, size: 4, narrow: narrow12, cgroup: accRO, cgSince: skbV54},
	{name: "data_meta", off: skbDataMeta, size: 4, kind: KindPacketMeta, tc: accRO},
	{name: "tstamp", off: skbTstamp, size: 8, since: skbV50, tc: accRW, cgroup: accRW},
	{name: "wire_len", off: skbWireLen, size: 4, narrow: narrow12, since: skbV50, tc: accRO},
	{name: "gso_segs", off: skbGSOSegs, size: 4, narrow: narrow12, since: skbV51, sock: accRO, tc: accRO, cgroup: accRO, lwt: accRO},
	{name: "sk", off: skbSk, size: 8, kind: KindSocketOrNull, since: skbV51, sock: accRO, tc: accRO, cgroup: accRO, lwt: accRO},
	{name: "gso_size", off: skbGSOSize, size: 4, narrow: narrow12, since: skbV57, sock: accRO, tc: accRO, cgroup: accRO, lwt: accRO},
	{name: "tstamp_type", off: skbTstampType, size: 1, since: skbV518, tc: accRO},
	{name: "hwtstamp", off: skbHwtstamp, size: 8, since: skbV516, tc: accRO, cgroup: accRO},
}

func skbLayout(t progs.Type, col func(skbRow) int) *Layout {
	l := &Layout{Type: t, Struct: "__sk_buff", Size: skbSize}
	for _, r := range skbRows {
		a := col(r)
		if a == accNO {
			continue
		}
		f := Field{
			Name: r.name, Off: r.off, Size: r.size, Kind: r.kind,
			Read: true, Write: a == accRW, Narrow: r.narrow, Span: r.span, Since: r.since,
		}
		switch t {
		case progs.TypeCgroupSKB:
			f.Since = laterRelease(f.Since, r.cgSince)
			f.WriteSince = r.cgWrSince
		case progs.TypeSchedCLS, progs.TypeSchedACT:
			f.WriteSince = r.tcWrSince
		}
		l.Fields = append(l.Fields, f)
	}
	return l
}

// laterRelease returns the later of two releases, where the zero value
// means "no requirement", not "newest".
func laterRelease(a, b bpf.KernelVersion) bpf.KernelVersion {
	if a.IsZero() {
		return b
	}
	if !b.IsZero() && a.Compare(b) < 0 {
		return b
	}
	return a
}

// The layouts of the __sk_buff program types. Socket filters read everything
// that does not need packet pointers or the tc and cgroup extras and write
// only cb. tc classifiers and actions have direct packet access and write
// mark, tc_index, priority, tc_classid, queue_mapping, tstamp and cb. Cgroup
// skb programs read the socket fields and the packet pointers (the latter
// only with CAP_BPF, which the model assumes) and write mark, priority, cb
// and tstamp.
var (
	skbSockLayout   = skbLayout(progs.TypeSocketFilter, func(r skbRow) int { return r.sock })
	skbTCLayout     = skbLayout(progs.TypeSchedCLS, func(r skbRow) int { return r.tc })
	skbActLayout    = skbLayout(progs.TypeSchedACT, func(r skbRow) int { return r.tc })
	skbCgroupLayout = skbLayout(progs.TypeCgroupSKB, func(r skbRow) int { return r.cgroup })

	// The lightweight tunnel types share one column. Which of them may
	// write packet data is a rule of the program type, not of the layout:
	// only lwt_xmit may.
	skbLWTInLayout   = skbLayout(progs.TypeLWTIn, func(r skbRow) int { return r.lwt })
	skbLWTOutLayout  = skbLayout(progs.TypeLWTOut, func(r skbRow) int { return r.lwt })
	skbLWTXmitLayout = skbLayout(progs.TypeLWTXmit, func(r skbRow) int { return r.lwt })

	// flowDissectorLayout is the __sk_buff of a flow dissector, which reads
	// data, data_end and flow_keys, whole, and nothing else. The verifier
	// oracle agrees on Linux 5.4 to 7.3.
	flowDissectorLayout = &Layout{Type: progs.TypeFlowDissector, Struct: "__sk_buff", Size: skbSize, Fields: []Field{
		{Name: "data", Off: skbData, Size: 4, Kind: KindPacket, Read: true},
		{Name: "data_end", Off: skbDataEnd, Size: 4, Kind: KindPacketEnd, Read: true},
		{Name: "flow_keys", Off: skbFlowKeys, Size: 8, Kind: KindFlowKeys, Read: true},
	}}
)

func init() {
	lookups = append(lookups, lookupSKB)
}

func lookupSKB(t progs.Type, _ progs.AttachType) (*Layout, bool) {
	switch t {
	case progs.TypeSocketFilter:
		return skbSockLayout, true
	case progs.TypeSchedCLS:
		return skbTCLayout, true
	case progs.TypeSchedACT:
		return skbActLayout, true
	case progs.TypeCgroupSKB:
		return skbCgroupLayout, true
	case progs.TypeLWTIn:
		return skbLWTInLayout, true
	case progs.TypeLWTOut:
		return skbLWTOutLayout, true
	case progs.TypeLWTXmit:
		return skbLWTXmitLayout, true
	case progs.TypeFlowDissector:
		return flowDissectorLayout, true
	}
	return nil, false
}
