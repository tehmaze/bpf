package object

import (
	"strings"

	"github.com/tehmaze/bpf/ebpf/progs"
)

// sectionDef is one row of the section-name table: the program type and
// attach type of the sections that start with name.
type sectionDef struct {
	// name is the section name without the attach point, such as "kprobe"
	// or "cgroup/bind4".
	name string

	typ    progs.Type
	attach progs.AttachType

	// target says that the section may continue with "/<attach point>",
	// which becomes [Program.AttachTo]; without it only name itself
	// matches.
	target bool

	// sleepable says that name has a ".s" variant for sleepable programs;
	// always makes every program of the section sleepable.
	sleepable, always bool
}

// sectionDefs is the table of section names, following the naming rules
// that libbpf documents for SEC("..."). An attach type of 0 stands for none,
// except in the cgroup_skb/ingress row, where it is the attach type
// [progs.AttachCgroupInetIngress].
var sectionDefs = []sectionDef{
	{name: "socket", typ: progs.TypeSocketFilter},
	{name: "sk_reuseport/migrate", typ: progs.TypeSKReuseport, attach: progs.AttachSKReuseportSelectOrMigrate},
	{name: "sk_reuseport", typ: progs.TypeSKReuseport, attach: progs.AttachSKReuseportSelect},
	{name: "sk_lookup", typ: progs.TypeSKLookup, attach: progs.AttachSKLookup},
	{name: "netfilter", typ: progs.TypeNetfilter, attach: progs.AttachNetfilter},
	{name: "syscall", typ: progs.TypeSyscall, sleepable: true, always: true},
	{name: "perf_event", typ: progs.TypePerfEvent},
	{name: "flow_dissector", typ: progs.TypeFlowDissector, attach: progs.AttachFlowDissector},
	{name: "lirc_mode2", typ: progs.TypeLircMode2, attach: progs.AttachLircMode2},

	{name: "xdp", typ: progs.TypeXDP, attach: progs.AttachXDP},
	{name: "xdp/devmap", typ: progs.TypeXDP, attach: progs.AttachXDPDevMap},
	{name: "xdp/cpumap", typ: progs.TypeXDP, attach: progs.AttachXDPCPUMap},
	{name: "xdp.frags", typ: progs.TypeXDP, attach: progs.AttachXDP},
	{name: "xdp.frags/devmap", typ: progs.TypeXDP, attach: progs.AttachXDPDevMap},
	{name: "xdp.frags/cpumap", typ: progs.TypeXDP, attach: progs.AttachXDPCPUMap},

	{name: "tc", typ: progs.TypeSchedCLS},
	{name: "tc/ingress", typ: progs.TypeSchedCLS, attach: progs.AttachTcxIngress},
	{name: "tc/egress", typ: progs.TypeSchedCLS, attach: progs.AttachTcxEgress},
	{name: "classifier", typ: progs.TypeSchedCLS},
	{name: "action", typ: progs.TypeSchedACT},
	{name: "tcx/ingress", typ: progs.TypeSchedCLS, attach: progs.AttachTcxIngress},
	{name: "tcx/egress", typ: progs.TypeSchedCLS, attach: progs.AttachTcxEgress},
	{name: "netkit/primary", typ: progs.TypeSchedCLS, attach: progs.AttachNetkitPrimary},
	{name: "netkit/peer", typ: progs.TypeSchedCLS, attach: progs.AttachNetkitPeer},

	{name: "lwt_in", typ: progs.TypeLWTIn},
	{name: "lwt_out", typ: progs.TypeLWTOut},
	{name: "lwt_xmit", typ: progs.TypeLWTXmit},
	{name: "lwt_seg6local", typ: progs.TypeLWTSeg6Local},

	{name: "sk_skb/stream_parser", typ: progs.TypeSKSKB, attach: progs.AttachSKSKBStreamParser},
	{name: "sk_skb/stream_verdict", typ: progs.TypeSKSKB, attach: progs.AttachSKSKBStreamVerdict},
	{name: "sk_skb/verdict", typ: progs.TypeSKSKB, attach: progs.AttachSKSKBVerdict},
	{name: "sk_skb", typ: progs.TypeSKSKB},
	{name: "sk_msg", typ: progs.TypeSKMsg, attach: progs.AttachSKMsgVerdict},
	{name: "sockops", typ: progs.TypeSockOps, attach: progs.AttachCgroupSockOps},

	{name: "cgroup_skb/ingress", typ: progs.TypeCgroupSKB, attach: progs.AttachCgroupInetIngress},
	{name: "cgroup_skb/egress", typ: progs.TypeCgroupSKB, attach: progs.AttachCgroupInetEgress},
	{name: "cgroup/skb", typ: progs.TypeCgroupSKB},
	{name: "cgroup/sock", typ: progs.TypeCgroupSock, attach: progs.AttachCgroupInetSockCreate},
	{name: "cgroup/sock_create", typ: progs.TypeCgroupSock, attach: progs.AttachCgroupInetSockCreate},
	{name: "cgroup/sock_release", typ: progs.TypeCgroupSock, attach: progs.AttachCgroupInetSockRelease},
	{name: "cgroup/post_bind4", typ: progs.TypeCgroupSock, attach: progs.AttachCgroupInet4PostBind},
	{name: "cgroup/post_bind6", typ: progs.TypeCgroupSock, attach: progs.AttachCgroupInet6PostBind},
	{name: "cgroup/dev", typ: progs.TypeCgroupDevice, attach: progs.AttachCgroupDevice},
	{name: "cgroup/bind4", typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupInet4Bind},
	{name: "cgroup/bind6", typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupInet6Bind},
	{name: "cgroup/connect4", typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupInet4Connect},
	{name: "cgroup/connect6", typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupInet6Connect},
	{name: "cgroup/connect_unix", typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupUnixConnect},
	{name: "cgroup/sendmsg4", typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupUDP4Sendmsg},
	{name: "cgroup/sendmsg6", typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupUDP6Sendmsg},
	{name: "cgroup/sendmsg_unix", typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupUnixSendmsg},
	{name: "cgroup/recvmsg4", typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupUDP4Recvmsg},
	{name: "cgroup/recvmsg6", typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupUDP6Recvmsg},
	{name: "cgroup/recvmsg_unix", typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupUnixRecvmsg},
	{name: "cgroup/getpeername4", typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupInet4Getpeername},
	{name: "cgroup/getpeername6", typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupInet6Getpeername},
	{name: "cgroup/getpeername_unix", typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupUnixGetpeername},
	{name: "cgroup/getsockname4", typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupInet4Getsockname},
	{name: "cgroup/getsockname6", typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupInet6Getsockname},
	{name: "cgroup/getsockname_unix", typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupUnixGetsockname},
	{name: "cgroup/sysctl", typ: progs.TypeCgroupSysctl, attach: progs.AttachCgroupSysctl},
	{name: "cgroup/getsockopt", typ: progs.TypeCgroupSockopt, attach: progs.AttachCgroupGetsockopt},
	{name: "cgroup/setsockopt", typ: progs.TypeCgroupSockopt, attach: progs.AttachCgroupSetsockopt},

	{name: "kprobe", typ: progs.TypeKprobe, target: true},
	{name: "kretprobe", typ: progs.TypeKprobe, target: true},
	{name: "ksyscall", typ: progs.TypeKprobe, target: true},
	{name: "kretsyscall", typ: progs.TypeKprobe, target: true},
	{name: "kprobe.multi", typ: progs.TypeKprobe, attach: progs.AttachTraceKprobeMulti, target: true},
	{name: "kretprobe.multi", typ: progs.TypeKprobe, attach: progs.AttachTraceKprobeMulti, target: true},
	{name: "kprobe.session", typ: progs.TypeKprobe, attach: progs.AttachTraceKprobeSession, target: true},
	{name: "uprobe", typ: progs.TypeKprobe, target: true, sleepable: true},
	{name: "uretprobe", typ: progs.TypeKprobe, target: true, sleepable: true},
	{name: "uprobe.multi", typ: progs.TypeKprobe, attach: progs.AttachTraceUprobeMulti, target: true, sleepable: true},
	{name: "uretprobe.multi", typ: progs.TypeKprobe, attach: progs.AttachTraceUprobeMulti, target: true, sleepable: true},
	{name: "uprobe.session", typ: progs.TypeKprobe, attach: progs.AttachTraceUprobeSession, target: true, sleepable: true},
	{name: "usdt", typ: progs.TypeKprobe, target: true},

	{name: "tracepoint", typ: progs.TypeTracepoint, target: true},
	{name: "tp", typ: progs.TypeTracepoint, target: true},
	{name: "raw_tracepoint", typ: progs.TypeRawTracepoint, target: true},
	{name: "raw_tp", typ: progs.TypeRawTracepoint, target: true},
	{name: "raw_tracepoint.w", typ: progs.TypeRawTracepointWritable, target: true},
	{name: "raw_tp.w", typ: progs.TypeRawTracepointWritable, target: true},
	{name: "tp_btf", typ: progs.TypeTracing, attach: progs.AttachTraceRawTP, target: true},

	{name: "fentry", typ: progs.TypeTracing, attach: progs.AttachTraceFentry, target: true, sleepable: true},
	{name: "fexit", typ: progs.TypeTracing, attach: progs.AttachTraceFexit, target: true, sleepable: true},
	{name: "fmod_ret", typ: progs.TypeTracing, attach: progs.AttachModifyReturn, target: true, sleepable: true},
	{name: "iter", typ: progs.TypeTracing, attach: progs.AttachTraceIter, target: true, sleepable: true},
	{name: "freplace", typ: progs.TypeExt, target: true},
	{name: "lsm", typ: progs.TypeLSM, attach: progs.AttachLSMMAC, target: true, sleepable: true},
	{name: "lsm_cgroup", typ: progs.TypeLSM, attach: progs.AttachLSMCgroup, target: true},
	{name: "struct_ops", typ: progs.TypeStructOps, target: true, sleepable: true},
}

// sectionInfo is what a section name says about its programs.
type sectionInfo struct {
	typ       progs.Type
	attach    progs.AttachType
	attachTo  string
	sleepable bool
}

// parseSection derives the program type, attach type and attach point from a
// section name. It reports false for a name the table does not know.
func parseSection(sec string) (sectionInfo, bool) {
	var (
		best    *sectionDef
		bestLen int
		bestS   bool
		rest    string
	)
	for i := range sectionDefs {
		d := &sectionDefs[i]
		for _, s := range [...]bool{false, true} {
			n := d.name
			if s {
				if !d.sleepable {
					continue
				}
				n += ".s"
			}
			var r string
			switch {
			case sec == n:
			case d.target && strings.HasPrefix(sec, n+"/"):
				r = sec[len(n)+1:]
			default:
				continue
			}
			if len(n) > bestLen {
				best, bestLen, bestS, rest = d, len(n), s, r
			}
		}
	}
	if best == nil {
		return sectionInfo{}, false
	}
	return sectionInfo{typ: best.typ, attach: best.attach, attachTo: rest, sleepable: bestS || best.always}, true
}

// parseSectionPrefix is the rule of [WithSectionPrefixes] for a name that
// parseSection does not know: the longest name in the table, of a section
// without an attach point, that sec starts with.
func parseSectionPrefix(sec string) (sectionInfo, bool) {
	var best *sectionDef
	for i := range sectionDefs {
		d := &sectionDefs[i]
		if d.target || !strings.HasPrefix(sec, d.name) {
			continue
		}
		if best == nil || len(d.name) > len(best.name) {
			best = d
		}
	}
	if best == nil {
		return sectionInfo{}, false
	}
	return sectionInfo{typ: best.typ, attach: best.attach, sleepable: best.always}, true
}
