package selftests

import "strings"

// ProgType is a BPF program type, named as libbpf names it (the
// BPF_PROG_TYPE_* constant without the prefix, lower case).
type ProgType string

// The program types that section names map to.
const (
	// ProgUnknown is the type of a section that no definition matches.
	ProgUnknown ProgType = "unknown"

	ProgSocketFilter   ProgType = "socket_filter"
	ProgKprobe         ProgType = "kprobe"
	ProgSchedCLS       ProgType = "sched_cls"
	ProgSchedACT       ProgType = "sched_act"
	ProgTracepoint     ProgType = "tracepoint"
	ProgXDP            ProgType = "xdp"
	ProgPerfEvent      ProgType = "perf_event"
	ProgCgroupSKB      ProgType = "cgroup_skb"
	ProgCgroupSock     ProgType = "cgroup_sock"
	ProgLWTIn          ProgType = "lwt_in"
	ProgLWTOut         ProgType = "lwt_out"
	ProgLWTXmit        ProgType = "lwt_xmit"
	ProgSockOps        ProgType = "sock_ops"
	ProgSKSKB          ProgType = "sk_skb"
	ProgCgroupDevice   ProgType = "cgroup_device"
	ProgSKMsg          ProgType = "sk_msg"
	ProgRawTracepoint  ProgType = "raw_tracepoint"
	ProgCgroupSockAddr ProgType = "cgroup_sock_addr"
	ProgLWTSeg6Local   ProgType = "lwt_seg6local"
	ProgLIRCMode2      ProgType = "lirc_mode2"
	ProgSKReuseport    ProgType = "sk_reuseport"
	ProgFlowDissector  ProgType = "flow_dissector"
	ProgCgroupSysctl   ProgType = "cgroup_sysctl"
	ProgRawTracepointW ProgType = "raw_tracepoint_writable"
	ProgCgroupSockopt  ProgType = "cgroup_sockopt"
	ProgTracing        ProgType = "tracing"
	ProgStructOps      ProgType = "struct_ops"
	ProgExt            ProgType = "ext"
	ProgLSM            ProgType = "lsm"
	ProgSKLookup       ProgType = "sk_lookup"
	ProgSyscall        ProgType = "syscall"
	ProgNetfilter      ProgType = "netfilter"
)

// AttachType is a BPF attach type, named as libbpf names it (the
// BPF_*/BPF_CGROUP_* constant without the prefix, lower case). It is
// AttachNone for program types that have no attach type of their own.
type AttachType string

// The attach types that section names imply.
const (
	// AttachNone marks a section that implies no attach type.
	AttachNone AttachType = ""

	AttachCgroupInetIngress    AttachType = "cgroup_inet_ingress"
	AttachCgroupInetEgress     AttachType = "cgroup_inet_egress"
	AttachCgroupInetSockCreate AttachType = "cgroup_inet_sock_create"
	AttachCgroupInetSockRel    AttachType = "cgroup_inet_sock_release"
	AttachCgroupSockOps        AttachType = "cgroup_sock_ops"
	AttachSKSKBStreamParser    AttachType = "sk_skb_stream_parser"
	AttachSKSKBStreamVerdict   AttachType = "sk_skb_stream_verdict"
	AttachCgroupDevice         AttachType = "cgroup_device"
	AttachSKMsgVerdict         AttachType = "sk_msg_verdict"
	AttachCgroupInet4Bind      AttachType = "cgroup_inet4_bind"
	AttachCgroupInet6Bind      AttachType = "cgroup_inet6_bind"
	AttachCgroupInet4Connect   AttachType = "cgroup_inet4_connect"
	AttachCgroupInet6Connect   AttachType = "cgroup_inet6_connect"
	AttachCgroupInet4PostBind  AttachType = "cgroup_inet4_post_bind"
	AttachCgroupInet6PostBind  AttachType = "cgroup_inet6_post_bind"
	AttachCgroupUDP4Sendmsg    AttachType = "cgroup_udp4_sendmsg"
	AttachCgroupUDP6Sendmsg    AttachType = "cgroup_udp6_sendmsg"
	AttachCgroupUDP4Recvmsg    AttachType = "cgroup_udp4_recvmsg"
	AttachCgroupUDP6Recvmsg    AttachType = "cgroup_udp6_recvmsg"
	AttachCgroupUnixConnect    AttachType = "cgroup_unix_connect"
	AttachCgroupUnixSendmsg    AttachType = "cgroup_unix_sendmsg"
	AttachCgroupUnixRecvmsg    AttachType = "cgroup_unix_recvmsg"
	AttachCgroupUnixBind       AttachType = "cgroup_unix_bind"
	AttachCgroupInet4Getpeer   AttachType = "cgroup_inet4_getpeername"
	AttachCgroupInet6Getpeer   AttachType = "cgroup_inet6_getpeername"
	AttachCgroupInet4Getsock   AttachType = "cgroup_inet4_getsockname"
	AttachCgroupInet6Getsock   AttachType = "cgroup_inet6_getsockname"
	AttachCgroupUnixGetpeer    AttachType = "cgroup_unix_getpeername"
	AttachCgroupUnixGetsock    AttachType = "cgroup_unix_getsockname"
	AttachCgroupSysctl         AttachType = "cgroup_sysctl"
	AttachCgroupGetsockopt     AttachType = "cgroup_getsockopt"
	AttachCgroupSetsockopt     AttachType = "cgroup_setsockopt"
	AttachTraceRawTP           AttachType = "trace_raw_tp"
	AttachTraceFentry          AttachType = "trace_fentry"
	AttachTraceFexit           AttachType = "trace_fexit"
	AttachModifyReturn         AttachType = "modify_return"
	AttachTraceIter            AttachType = "trace_iter"
	AttachLSMMac               AttachType = "lsm_mac"
	AttachLSMCgroup            AttachType = "lsm_cgroup"
	AttachFlowDissector        AttachType = "flow_dissector"
	AttachSKLookup             AttachType = "sk_lookup"
	AttachXDP                  AttachType = "xdp"
	AttachXDPDevmap            AttachType = "xdp_devmap"
	AttachXDPCpumap            AttachType = "xdp_cpumap"
	AttachSKReuseportSelect    AttachType = "sk_reuseport_select"
	AttachSKReuseportMigrate   AttachType = "sk_reuseport_select_or_migrate"
	AttachNetfilter            AttachType = "netfilter"
	AttachPerfEvent            AttachType = "perf_event"
	AttachTraceKprobeMulti     AttachType = "trace_kprobe_multi"
	AttachTraceKprobeSession   AttachType = "trace_kprobe_session"
	AttachTraceUprobeMulti     AttachType = "trace_uprobe_multi"
	AttachTraceUprobeSession   AttachType = "trace_uprobe_session"
	AttachTCXIngress           AttachType = "tcx_ingress"
	AttachTCXEgress            AttachType = "tcx_egress"
	AttachNetkitPrimary        AttachType = "netkit_primary"
	AttachNetkitPeer           AttachType = "netkit_peer"
	AttachLIRCMode2            AttachType = "lirc_mode2"
)

// sectionDef is one row of the table that libbpf calls section_defs. A name
// matches a section that equals it, or that continues with "/" (the attach
// target); a name ending in "/" matches only the longer form. A ".s" suffix
// on the program class marks a sleepable program and maps to the same type.
type sectionDef struct {
	name   string
	typ    ProgType
	attach AttachType
}

// sectionDefs is ordered so that the first match wins: the longer, more
// specific names come before the names they extend.
var sectionDefs = []sectionDef{
	{"socket", ProgSocketFilter, AttachNone},
	{"sk_reuseport/migrate", ProgSKReuseport, AttachSKReuseportMigrate},
	{"sk_reuseport", ProgSKReuseport, AttachSKReuseportSelect},
	{"kprobe.multi", ProgKprobe, AttachTraceKprobeMulti},
	{"kretprobe.multi", ProgKprobe, AttachTraceKprobeMulti},
	{"kprobe.session", ProgKprobe, AttachTraceKprobeSession},
	{"uprobe.multi.s", ProgKprobe, AttachTraceUprobeMulti},
	{"uretprobe.multi.s", ProgKprobe, AttachTraceUprobeMulti},
	{"uprobe.multi", ProgKprobe, AttachTraceUprobeMulti},
	{"uretprobe.multi", ProgKprobe, AttachTraceUprobeMulti},
	{"uprobe.session", ProgKprobe, AttachTraceUprobeSession},
	{"uprobe.s", ProgKprobe, AttachNone},
	{"uretprobe.s", ProgKprobe, AttachNone},
	{"kprobe", ProgKprobe, AttachNone},
	{"uprobe", ProgKprobe, AttachNone},
	{"kretprobe", ProgKprobe, AttachNone},
	{"uretprobe", ProgKprobe, AttachNone},
	{"ksyscall", ProgKprobe, AttachNone},
	{"kretsyscall", ProgKprobe, AttachNone},
	{"usdt", ProgKprobe, AttachNone},
	{"tc/ingress", ProgSchedCLS, AttachTCXIngress},
	{"tc/egress", ProgSchedCLS, AttachTCXEgress},
	{"tcx/ingress", ProgSchedCLS, AttachTCXIngress},
	{"tcx/egress", ProgSchedCLS, AttachTCXEgress},
	{"tc", ProgSchedCLS, AttachNone},
	{"classifier", ProgSchedCLS, AttachNone},
	{"action", ProgSchedACT, AttachNone},
	{"netkit/primary", ProgSchedCLS, AttachNetkitPrimary},
	{"netkit/peer", ProgSchedCLS, AttachNetkitPeer},
	{"tracepoint", ProgTracepoint, AttachNone},
	{"tp", ProgTracepoint, AttachNone},
	{"raw_tracepoint.w", ProgRawTracepointW, AttachNone},
	{"raw_tp.w", ProgRawTracepointW, AttachNone},
	{"raw_tracepoint", ProgRawTracepoint, AttachNone},
	{"raw_tp", ProgRawTracepoint, AttachNone},
	{"tp_btf", ProgTracing, AttachTraceRawTP},
	{"fentry.s", ProgTracing, AttachTraceFentry},
	{"fentry", ProgTracing, AttachTraceFentry},
	{"fmod_ret.s", ProgTracing, AttachModifyReturn},
	{"fmod_ret", ProgTracing, AttachModifyReturn},
	{"fexit.s", ProgTracing, AttachTraceFexit},
	{"fexit", ProgTracing, AttachTraceFexit},
	{"freplace", ProgExt, AttachNone},
	{"lsm_cgroup", ProgLSM, AttachLSMCgroup},
	{"lsm.s", ProgLSM, AttachLSMMac},
	{"lsm", ProgLSM, AttachLSMMac},
	{"iter.s", ProgTracing, AttachTraceIter},
	{"iter", ProgTracing, AttachTraceIter},
	{"syscall", ProgSyscall, AttachNone},
	{"xdp.frags/devmap", ProgXDP, AttachXDPDevmap},
	{"xdp/devmap", ProgXDP, AttachXDPDevmap},
	{"xdp.frags/cpumap", ProgXDP, AttachXDPCpumap},
	{"xdp/cpumap", ProgXDP, AttachXDPCpumap},
	{"xdp.frags", ProgXDP, AttachXDP},
	{"xdp", ProgXDP, AttachXDP},
	{"perf_event", ProgPerfEvent, AttachNone},
	{"lwt_in", ProgLWTIn, AttachNone},
	{"lwt_out", ProgLWTOut, AttachNone},
	{"lwt_xmit", ProgLWTXmit, AttachNone},
	{"lwt_seg6local", ProgLWTSeg6Local, AttachNone},
	{"sockops", ProgSockOps, AttachCgroupSockOps},
	{"sk_skb/stream_parser", ProgSKSKB, AttachSKSKBStreamParser},
	{"sk_skb/stream_verdict", ProgSKSKB, AttachSKSKBStreamVerdict},
	{"sk_skb", ProgSKSKB, AttachNone},
	{"sk_msg", ProgSKMsg, AttachSKMsgVerdict},
	{"lirc_mode2", ProgLIRCMode2, AttachLIRCMode2},
	{"flow_dissector", ProgFlowDissector, AttachFlowDissector},
	{"cgroup_skb/ingress", ProgCgroupSKB, AttachCgroupInetIngress},
	{"cgroup_skb/egress", ProgCgroupSKB, AttachCgroupInetEgress},
	{"cgroup/skb", ProgCgroupSKB, AttachNone},
	{"cgroup/sock_create", ProgCgroupSock, AttachCgroupInetSockCreate},
	{"cgroup/sock_release", ProgCgroupSock, AttachCgroupInetSockRel},
	{"cgroup/sock", ProgCgroupSock, AttachCgroupInetSockCreate},
	{"cgroup/post_bind4", ProgCgroupSock, AttachCgroupInet4PostBind},
	{"cgroup/post_bind6", ProgCgroupSock, AttachCgroupInet6PostBind},
	{"cgroup/bind4", ProgCgroupSockAddr, AttachCgroupInet4Bind},
	{"cgroup/bind6", ProgCgroupSockAddr, AttachCgroupInet6Bind},
	{"cgroup/connect4", ProgCgroupSockAddr, AttachCgroupInet4Connect},
	{"cgroup/connect6", ProgCgroupSockAddr, AttachCgroupInet6Connect},
	{"cgroup/connect_unix", ProgCgroupSockAddr, AttachCgroupUnixConnect},
	{"cgroup/sendmsg4", ProgCgroupSockAddr, AttachCgroupUDP4Sendmsg},
	{"cgroup/sendmsg6", ProgCgroupSockAddr, AttachCgroupUDP6Sendmsg},
	{"cgroup/sendmsg_unix", ProgCgroupSockAddr, AttachCgroupUnixSendmsg},
	{"cgroup/recvmsg4", ProgCgroupSockAddr, AttachCgroupUDP4Recvmsg},
	{"cgroup/recvmsg6", ProgCgroupSockAddr, AttachCgroupUDP6Recvmsg},
	{"cgroup/recvmsg_unix", ProgCgroupSockAddr, AttachCgroupUnixRecvmsg},
	{"cgroup/bind_unix", ProgCgroupSockAddr, AttachCgroupUnixBind},
	{"cgroup/getpeername4", ProgCgroupSockAddr, AttachCgroupInet4Getpeer},
	{"cgroup/getpeername6", ProgCgroupSockAddr, AttachCgroupInet6Getpeer},
	{"cgroup/getpeername_unix", ProgCgroupSockAddr, AttachCgroupUnixGetpeer},
	{"cgroup/getsockname4", ProgCgroupSockAddr, AttachCgroupInet4Getsock},
	{"cgroup/getsockname6", ProgCgroupSockAddr, AttachCgroupInet6Getsock},
	{"cgroup/getsockname_unix", ProgCgroupSockAddr, AttachCgroupUnixGetsock},
	{"cgroup/dev", ProgCgroupDevice, AttachCgroupDevice},
	{"cgroup/sysctl", ProgCgroupSysctl, AttachCgroupSysctl},
	{"cgroup/getsockopt", ProgCgroupSockopt, AttachCgroupGetsockopt},
	{"cgroup/setsockopt", ProgCgroupSockopt, AttachCgroupSetsockopt},
	{"sk_lookup", ProgSKLookup, AttachSKLookup},
	{"netfilter", ProgNetfilter, AttachNetfilter},
	{"struct_ops.s", ProgStructOps, AttachNone},
	{"struct_ops", ProgStructOps, AttachNone},
}

// SectionType returns the program type and expected attach type that libbpf's
// section definitions give a section name. A section that has no definition
// yields ProgUnknown. For a section such as "fentry/foo" or "tc" the
// attach target after the first "/" is not part of the name that is
// matched.
func SectionType(section string) (ProgType, AttachType) {
	// A leading "?" marks a program that libbpf does not load on its own.
	section = strings.TrimPrefix(section, "?")
	for _, d := range sectionDefs {
		if section == d.name || strings.HasPrefix(section, d.name+"/") {
			return d.typ, d.attach
		}
	}
	return ProgUnknown, AttachNone
}
