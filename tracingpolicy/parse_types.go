package tracingpolicy

import (
	"slices"
	"strings"
)

// typeFlags classify an argument type by what filters can do with it.
type typeFlags uint16

const (
	// tfS32 is a signed integer of at most 32 bits, read with ParseInt(v, 0, 32).
	tfS32 typeFlags = 1 << iota

	// tfU32 is an unsigned integer of at most 32 bits.
	tfU32

	// tfS64 is a signed 64-bit integer.
	tfS64

	// tfU64 is an unsigned 64-bit integer.
	tfU64

	// tfStr is a type whose Equal, NotEqual and SubString filters compare
	// strings.
	tfStr

	// tfFile is a file or path, the types FileType accepts.
	tfFile

	// tfSock is sock, skb, sockaddr or socket: the types of the socket
	// operators.
	tfSock

	// tfSockaddr is sockaddr, which has only the source address, source port
	// and family.
	tfSockaddr

	// tfSockUn is sockaddr_un, which has Family and the string operators.
	tfSockUn

	// tfCap is a capability set.
	tfCap

	// tfSyscall is syscall64, the type of the syscall lists.
	tfSyscall

	// tfAuto is a type that is only known from the tracepoint format; no
	// type-specific check applies.
	tfAuto
)

const tfInt = tfS32 | tfU32 | tfS64 | tfU64

// argTypes are the type names of the CRD enum (identical in v1.7.1 and
// v1.8.0) and the flags of the generic type each maps to
// (pkg/generictypes/generictypes.go). A type the generic table does not know
// by name (auto, bpf_cmd) has no flags.
var argTypes = map[string]typeFlags{
	"auto": tfAuto,

	"int":    tfS32,
	"sint8":  tfS32,
	"int8":   tfS32,
	"sint16": tfS32,
	"int16":  tfS32,
	"sint32": tfS32,
	"int32":  tfS32,
	"size_t": tfS32,
	"uint8":  tfU32,
	"uint16": tfU32,
	"uint32": tfU32,
	"long":   tfS64,
	"sint64": tfS64,
	"int64":  tfS64,
	"ulong":  tfU64,
	"uint64": tfU64,

	"syscall64": tfS64 | tfSyscall,

	"string":          tfStr,
	"char_buf":        tfStr,
	"fd":              tfStr,
	"file":            tfStr | tfFile,
	"path":            tfStr | tfFile,
	"dentry":          tfStr,
	"linux_binprm":    tfStr,
	"data_loc":        tfStr,
	"net_device":      tfStr,
	"sockaddr_un":     tfStr | tfSockUn,
	"sock":            tfSock,
	"skb":             tfSock,
	"socket":          tfSock,
	"sockaddr":        tfSock | tfSockaddr,
	"kernel_cap_t":    tfCap,
	"cap_inheritable": tfCap,
	"cap_permitted":   tfCap,
	"cap_effective":   tfCap,

	"char_iovec":     0,
	"filename":       0,
	"cred":           0,
	"const_buf":      0,
	"nop":            0,
	"bpf_attr":       0,
	"perf_event":     0,
	"bpf_map":        0,
	"user_namespace": 0,
	"capability":     0,
	"kiocb":          0,
	"iov_iter":       0,
	"load_info":      0,
	"module":         0,
	"bpf_cmd":        0,
	"bpf_prog":       0,
}

// argTypeNames lists the type names, sorted, for messages.
var argTypeNames = func() []string {
	names := make([]string, 0, len(argTypes))
	for n := range argTypes {
		names = append(names, n)
	}

	slices.Sort(names)

	return names
}()

// nsTypes are the namespace types of matchNamespaces and
// matchNamespaceChanges, in their CRD spelling. Tetragon looks them up
// lower-cased (namespaceTypeTable in selectors/kernel.go).
var nsTypes = []string{
	"Uts", "Ipc", "Mnt", "Pid", "PidForChildren", "Net", "Time",
	"TimeForChildren", "Cgroup", "User",
}

// capTypes are the capability set names, in their CRD spelling.
var capTypes = []string{"Effective", "Inheritable", "Permitted"}

// capabilityNames are the keys of tetragon.CapabilitiesType_value
// (api/v1/tetragon/capabilities.pb.go). CAP_DAC_OVERRIDE is spelled
// DAC_OVERRIDE there; Tetragon accepts that spelling only.
var capabilityNames = []string{
	"CAP_CHOWN", "DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_FOWNER",
	"CAP_FSETID", "CAP_KILL", "CAP_SETGID", "CAP_SETUID", "CAP_SETPCAP",
	"CAP_LINUX_IMMUTABLE", "CAP_NET_BIND_SERVICE", "CAP_NET_BROADCAST",
	"CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_IPC_LOCK", "CAP_IPC_OWNER",
	"CAP_SYS_MODULE", "CAP_SYS_RAWIO", "CAP_SYS_CHROOT", "CAP_SYS_PTRACE",
	"CAP_SYS_PACCT", "CAP_SYS_ADMIN", "CAP_SYS_BOOT", "CAP_SYS_NICE",
	"CAP_SYS_RESOURCE", "CAP_SYS_TIME", "CAP_SYS_TTY_CONFIG", "CAP_MKNOD",
	"CAP_LEASE", "CAP_AUDIT_WRITE", "CAP_AUDIT_CONTROL", "CAP_SETFCAP",
	"CAP_MAC_OVERRIDE", "CAP_MAC_ADMIN", "CAP_SYSLOG", "CAP_WAKE_ALARM",
	"CAP_BLOCK_SUSPEND", "CAP_AUDIT_READ", "CAP_PERFMON", "CAP_BPF",
	"CAP_CHECKPOINT_RESTORE",
}

// addressFamilies are the names Family accepts (reader/network, Linux).
var addressFamilies = []string{
	"AF_UNSPEC", "AF_UNIX", "AF_INET", "AF_AX25", "AF_IPX", "AF_APPLETALK",
	"AF_NETROM", "AF_BRIDGE", "AF_ATMPVC", "AF_X25", "AF_INET6", "AF_ROSE",
	"AF_DECnet", "AF_NETBEUI", "AF_SECURITY", "AF_KEY", "AF_NETLINK",
	"AF_PACKET", "AF_ASH", "AF_ECONET", "AF_ATMSVC", "AF_RDS", "AF_IRDA",
	"AF_PPPOX", "AF_WANPIPE", "AF_LLC", "AF_IB", "AF_MPLS", "AF_CAN",
	"AF_TIPC", "AF_BLUETOOTH", "AF_IUCV", "AF_RXRPC", "AF_ISDN", "AF_PHONET",
	"AF_IEEE802154", "AF_CAIF", "AF_ALG", "AF_NFC", "AF_VSOCK", "AF_KCM",
	"AF_QIPCRTR", "AF_SMC", "AF_XDP", "AF_MCTP",
}

// ipProtocols are the names Protocol accepts (reader/network/inet.go).
var ipProtocols = []string{
	"IPPROTO_IP", "IPPROTO_ICMP", "IPPROTO_IGMP", "IPPROTO_IPIP", "IPPROTO_TCP",
	"IPPROTO_EGP", "IPPROTO_PUP", "IPPROTO_UDP", "IPPROTO_IDP", "IPPROTO_TP",
	"IPPROTO_DCCP", "IPPROTO_IPV6", "IPPROTO_RSVP", "IPPROTO_GRE",
	"IPPROTO_ESP", "IPPROTO_AH", "IPPROTO_MTP", "IPPROTO_BEETPH",
	"IPPROTO_ENCAP", "IPPROTO_PIM", "IPPROTO_COMP", "IPPROTO_SCTP",
	"IPPROTO_UDPLITE", "IPPROTO_MPLS", "IPPROTO_ETHERNET", "IPPROTO_RAW",
	"IPPROTO_MPTCP",
}

// tcpStates are the names State accepts (reader/network/inet.go).
var tcpStates = []string{
	"TCP_ESTABLISHED", "TCP_SYN_SENT", "TCP_SYN_RECV", "TCP_FIN_WAIT1",
	"TCP_FIN_WAIT2", "TCP_TIME_WAIT", "TCP_CLOSE", "TCP_CLOSE_WAIT",
	"TCP_LAST_ACK", "TCP_LISTEN", "TCP_CLOSING", "TCP_NEW_SYN_RECV",
}

// fileTypes are the names FileType accepts (fileTypeTable in
// selectors/kernel.go); they are case-sensitive.
var fileTypes = []string{
	"sock", "socket", "lnk", "link", "reg", "regular", "blk", "block", "dir",
	"chr", "char", "fifo", "pipe",
}

// foldIndex returns the entry of names equal to s ignoring case, or "".
func foldIndex(names []string, s string) string {
	for _, n := range names {
		if strings.EqualFold(n, s) {
			return n
		}
	}

	return ""
}
