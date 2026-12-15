package loadcheck

import (
	"errors"
	"fmt"
	"syscall"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// Errors reported by the package. Use [errors.Is] to test for them.
var (
	// ErrUnsupportedOS is returned on every operating system but Linux.
	ErrUnsupportedOS = errors.New("loadcheck: unsupported operating system (Linux only)")

	// ErrEBPFUnavailable is wrapped by the errors of the harness when the
	// kernel does not let this process load eBPF programs: no privilege,
	// bpf(2) disabled or not built in. See [Available].
	ErrEBPFUnavailable = errors.New("loadcheck: eBPF is not available")

	// ErrSeccompUnavailable is wrapped when the kernel does not let this
	// process install seccomp filters. See [Available].
	ErrSeccompUnavailable = errors.New("loadcheck: seccomp is not available")
)

// Result is the kernel's verdict on one program.
type Result struct {
	// Loaded reports that the kernel accepted the program.
	Loaded bool

	// Kernel is the running kernel's release (major and minor, from uname).
	Kernel bpf.KernelVersion

	// Release is the full uname release string, for example
	// "6.1.0-18-amd64".
	Release string

	// Errno is the error the kernel gave when it rejected the program, and
	// zero when it loaded.
	Errno syscall.Errno

	// Log is the full verifier log of an eBPF program, and the empty string
	// for classic programs, which have no log.
	Log string

	// Errors is Log parsed by [ParseLog], on a rejection. It is best effort.
	Errors []LogError
}

// LogError is one error found in a verifier log.
type LogError struct {
	// PC is the index of the failing instruction, counted in 8-byte slots
	// as the verifier counts (an LD_IMM64 takes two), or -1 when the
	// message does not say. See [SlotIndex] to map it back to a
	// []ebpf.Instruction index.
	PC int

	// Message is the verifier's complaint, for example "R0 !read_ok".
	Message string
}

func (e LogError) String() string {
	if e.PC < 0 {
		return e.Message
	}
	return fmt.Sprintf("insn %d: %s", e.PC, e.Message)
}

// ProgType is an eBPF program type, using the BPF_PROG_TYPE_* numbering of
// include/uapi/linux/bpf.h.
type ProgType uint32

// Program types.
const (
	ProgUnspec                ProgType = 0
	ProgSocketFilter          ProgType = 1
	ProgKprobe                ProgType = 2
	ProgSchedCLS              ProgType = 3
	ProgSchedACT              ProgType = 4
	ProgTracepoint            ProgType = 5
	ProgXDP                   ProgType = 6
	ProgPerfEvent             ProgType = 7
	ProgCgroupSKB             ProgType = 8
	ProgCgroupSock            ProgType = 9
	ProgLWTIn                 ProgType = 10
	ProgLWTOut                ProgType = 11
	ProgLWTXmit               ProgType = 12
	ProgSockOps               ProgType = 13
	ProgSKSKB                 ProgType = 14
	ProgCgroupDevice          ProgType = 15
	ProgSKMsg                 ProgType = 16
	ProgRawTracepoint         ProgType = 17
	ProgCgroupSockAddr        ProgType = 18
	ProgLWTSeg6Local          ProgType = 19
	ProgLircMode2             ProgType = 20
	ProgSKReuseport           ProgType = 21
	ProgFlowDissector         ProgType = 22
	ProgCgroupSysctl          ProgType = 23
	ProgRawTracepointWritable ProgType = 24
	ProgCgroupSockopt         ProgType = 25
	ProgTracing               ProgType = 26
	ProgStructOps             ProgType = 27
	ProgExt                   ProgType = 28
	ProgLSM                   ProgType = 29
	ProgSKLookup              ProgType = 30
	ProgSyscall               ProgType = 31
	ProgNetfilter             ProgType = 32
)

var progTypeNames = [...]string{
	"unspec", "socket_filter", "kprobe", "sched_cls", "sched_act", "tracepoint",
	"xdp", "perf_event", "cgroup_skb", "cgroup_sock", "lwt_in", "lwt_out",
	"lwt_xmit", "sock_ops", "sk_skb", "cgroup_device", "sk_msg",
	"raw_tracepoint", "cgroup_sock_addr", "lwt_seg6local", "lirc_mode2",
	"sk_reuseport", "flow_dissector", "cgroup_sysctl",
	"raw_tracepoint_writable", "cgroup_sockopt", "tracing", "struct_ops",
	"ext", "lsm", "sk_lookup", "syscall", "netfilter",
}

// String returns the kernel's name for the type without the BPF_PROG_TYPE_
// prefix, in lower case.
func (t ProgType) String() string {
	if int(t) < len(progTypeNames) {
		return progTypeNames[t]
	}
	return fmt.Sprintf("ProgType(%d)", uint32(t))
}

// ProgramSpec describes an eBPF program to load.
type ProgramSpec struct {
	// Type is the program type.
	Type ProgType

	// AttachType is the expected attach type (BPF_CGROUP_*, ...), for the
	// types that need one. Zero means none.
	AttachType uint32

	// License is the license string. The default is "GPL".
	License string

	// Instructions is the program. Map loads (ebpf.LdMapFD, ebpf.LdMapValue)
	// name an entry of Maps by index; LoadEBPF replaces the index by the
	// file descriptor of the map it created, in a copy of the program.
	Instructions []ebpf.Instruction

	// Maps are created before the program is loaded, and closed after it.
	Maps []MapSpec

	// KernelVersion is the kern_version field, which kernels before 5.0
	// compare with their own release for kprobe programs. When it is zero
	// and Type is [ProgKprobe], the running kernel's release is used.
	KernelVersion uint32
}

// MapSpec describes a map that [ProgramSpec] programs refer to.
type MapSpec struct {
	Type       maps.Type
	KeySize    uint32
	ValueSize  uint32
	MaxEntries uint32
	Flags      uint32
}

// Option tunes [LoadEBPF].
type Option func(*config)

type config struct {
	logLevel int
	logSize  int
	logMax   int
}

// WithLogLevel sets the verifier log level: 1 (the default) logs errors and
// statistics, 2 also logs the register state at every instruction, 0 asks
// for no log at all. Other values are clamped to 0..2.
func WithLogLevel(level int) Option {
	return func(c *config) { c.logLevel = max(0, min(level, 2)) }
}

// WithLogBuffer sets the initial and the maximum size of the log buffer in
// bytes. When the kernel runs out of room (ENOSPC) the buffer is made four
// times larger until the maximum is reached. The defaults are 64 KiB and
// 128 MiB. Sizes below 128 bytes, which kernels refuse, are raised to 128.
func WithLogBuffer(initial, maximum int) Option {
	return func(c *config) {
		c.logSize = max(initial, 1)
		c.logMax = max(maximum, c.logSize)
	}
}
