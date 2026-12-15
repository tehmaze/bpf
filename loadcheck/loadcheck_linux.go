//go:build linux

package loadcheck

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/cbpf"
	"github.com/tehmaze/bpf/ebpf"
)

// bpfMapCreateAttr is the part of union bpf_attr that BPF_MAP_CREATE needs
// on every kernel since 4.19 (up to numa_node). Fields behind it, such as
// map_name and the BTF ids, stay zero: the kernel treats a short attribute as
// zero filled, and old kernels refuse unknown non-zero tails.
type bpfMapCreateAttr struct {
	MapType    uint32
	KeySize    uint32
	ValueSize  uint32
	MaxEntries uint32
	MapFlags   uint32
	InnerMapFD uint32
	NumaNode   uint32
}

// bpfProgLoadAttr is the BPF_PROG_LOAD part of union bpf_attr up to
// expected_attach_type, all of which Linux 4.19 knows. The BTF and line info
// fields behind it stay zero.
type bpfProgLoadAttr struct {
	ProgType           uint32
	InsnCnt            uint32
	Insns              uint64
	License            uint64
	LogLevel           uint32
	LogSize            uint32
	LogBuf             uint64
	KernVersion        uint32
	ProgFlags          uint32
	ProgName           [16]byte
	ProgIfindex        uint32
	ExpectedAttachType uint32
}

func bpfSyscall(cmd int, attr unsafe.Pointer, size uintptr) (int, syscall.Errno) {
	r, _, e := unix.Syscall(unix.SYS_BPF, uintptr(cmd), uintptr(attr), size)
	if e != 0 {
		return -1, e
	}
	return int(r), 0
}

var (
	unameOnce    sync.Once
	unameRelease string
	unameKernel  bpf.KernelVersion
	unameCode    uint32
)

// release returns the running kernel's uname release, its major and minor
// version and the LINUX_VERSION_CODE that goes with it.
func release() (string, bpf.KernelVersion, uint32) {
	unameOnce.Do(func() {
		var u unix.Utsname
		if err := unix.Uname(&u); err != nil {
			return
		}
		unameRelease = string(u.Release[:bytes.IndexByte(u.Release[:], 0)])
		unameKernel, _ = bpf.ParseKernelVersion(unameRelease)
		var maj, mnr, patch int
		parts := strings.FieldsFunc(unameRelease, func(r rune) bool { return r < '0' || r > '9' })
		if len(parts) >= 3 {
			maj, _ = strconv.Atoi(parts[0])
			mnr, _ = strconv.Atoi(parts[1])
			patch, _ = strconv.Atoi(parts[2])
		}
		unameCode = uint32(maj<<16 | mnr<<8 | min(patch, 255))
	})
	return unameRelease, unameKernel, unameCode
}

// RunningKernel returns the release of the running kernel as uname reports
// it: the major and minor version, and the full release string such as
// "6.1.0-18-amd64".
func RunningKernel() (bpf.KernelVersion, string) {
	rel, k, _ := release()
	return k, rel
}

func newResult() Result {
	rel, k, _ := release()
	return Result{Release: rel, Kernel: k}
}

// minLogSize is the smallest log buffer the kernel accepts.
const minLogSize = 128

func newConfig(opts []Option) config {
	c := config{logLevel: 1, logSize: 1 << 16, logMax: 1 << 27}
	for _, o := range opts {
		o(&c)
	}
	// Kernels refuse (EINVAL, without a log) a buffer smaller than 128
	// bytes, which is not an error in the program.
	c.logSize = max(c.logSize, minLogSize)
	c.logMax = max(c.logMax, c.logSize)
	return c
}

var memlockOnce sync.Once

// raiseMemlock lifts RLIMIT_MEMLOCK, which kernels before 5.11 charge map and
// program memory to. It is best effort: without privilege nothing changes.
func raiseMemlock() {
	memlockOnce.Do(func() {
		inf := ^uint64(0)
		_ = unix.Setrlimit(unix.RLIMIT_MEMLOCK, &unix.Rlimit{Cur: inf, Max: inf})
	})
}

// createMap creates one map and returns its file descriptor.
func createMap(m MapSpec) (int, syscall.Errno) {
	attr := bpfMapCreateAttr{
		MapType: uint32(m.Type), KeySize: m.KeySize, ValueSize: m.ValueSize,
		MaxEntries: m.MaxEntries, MapFlags: m.Flags,
	}
	return bpfSyscall(unix.BPF_MAP_CREATE, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
}

// LoadEBPF asks the kernel to load spec, and reports whether it did.
//
// The maps of spec are created first and their file descriptors patched
// into a copy of the program (spec.Instructions is not modified). The
// program is loaded with the verifier log enabled; the log buffer grows on
// ENOSPC. Everything the call opens is closed before it returns: a loaded
// program is not kept, nor attached.
//
// A rejection by the kernel is not an error: the result has Loaded false,
// the errno, the log and the parsed [Result.Errors]. The error is non-nil
// only when the harness cannot ask the question: the program cannot be
// encoded, a map cannot be created, or the kernel refuses bpf(2) altogether
// (ENOSYS, EPERM: the error then wraps [ErrEBPFUnavailable]).
func LoadEBPF(spec ProgramSpec, opts ...Option) (Result, error) {
	cfg := newConfig(opts)
	res := newResult()
	raiseMemlock()

	var fds []int
	defer func() {
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
	}()
	for i, m := range spec.Maps {
		fd, errno := createMap(m)
		if errno != 0 {
			return res, mapError(i, m, errno)
		}
		fds = append(fds, fd)
	}

	insns := make([]ebpf.Instruction, len(spec.Instructions))
	copy(insns, spec.Instructions)
	for i, ins := range insns {
		if ins.Op != ebpf.OpLdImm64 || (ins.Src != ebpf.PseudoMapFD && ins.Src != ebpf.PseudoMapValue) {
			continue
		}
		idx := int(ins.Imm)
		if idx < 0 || idx >= len(fds) {
			return res, fmt.Errorf("loadcheck: instruction %d refers to map %d, but the spec has %d maps", i, idx, len(fds))
		}
		// The map index sits in the low half, the value offset of a
		// map-value load in the high half of the 64-bit immediate.
		ins.Imm = int32(fds[idx])
		ins.Imm64 = ins.Imm64&^0xffffffff | uint64(uint32(fds[idx]))
		insns[i] = ins
	}
	code, err := ebpf.Encode(insns, binary.NativeEndian)
	if err != nil {
		return res, fmt.Errorf("loadcheck: %w", err)
	}

	license := spec.License
	if license == "" {
		license = "GPL"
	}
	lic := append([]byte(license), 0)
	var insnPtr uint64
	if len(code) > 0 {
		insnPtr = uint64(uintptr(unsafe.Pointer(&code[0])))
	}
	attr := bpfProgLoadAttr{
		ProgType:           uint32(spec.Type),
		InsnCnt:            uint32(len(code) / ebpf.SlotSize),
		Insns:              insnPtr,
		License:            uint64(uintptr(unsafe.Pointer(&lic[0]))),
		KernVersion:        spec.KernelVersion,
		ExpectedAttachType: spec.AttachType,
	}
	if attr.KernVersion == 0 && spec.Type == ProgKprobe {
		_, _, attr.KernVersion = release()
	}

	size := cfg.logSize
	for {
		var logBuf []byte
		if cfg.logLevel > 0 {
			logBuf = make([]byte, size)
			attr.LogLevel = uint32(cfg.logLevel)
			attr.LogSize = uint32(len(logBuf))
			attr.LogBuf = uint64(uintptr(unsafe.Pointer(&logBuf[0])))
		}
		fd, errno := bpfSyscall(unix.BPF_PROG_LOAD, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
		runtime.KeepAlive(code)
		runtime.KeepAlive(lic)
		runtime.KeepAlive(logBuf)
		res.Log = cString(logBuf)
		if errno == 0 {
			_ = unix.Close(fd)
			res.Loaded = true
			return res, nil
		}
		if errno == syscall.ENOSPC && cfg.logLevel > 0 && size < cfg.logMax {
			size = min(size*4, cfg.logMax)
			continue
		}
		switch errno {
		case syscall.ENOSYS:
			return res, fmt.Errorf("%w: bpf(2) is not implemented by this kernel: %w", ErrEBPFUnavailable, errno)
		case syscall.EPERM:
			return res, fmt.Errorf("%w: %s: %w", ErrEBPFUnavailable, privilegeHint(), errno)
		}
		res.Errno = errno
		res.Errors = ParseLog(res.Log)
		return res, nil
	}
}

func mapError(i int, m MapSpec, errno syscall.Errno) error {
	if errno == syscall.ENOSYS || errno == syscall.EPERM {
		return fmt.Errorf("%w: creating map %d (%v): %s: %w", ErrEBPFUnavailable, i, m.Type, privilegeHint(), errno)
	}
	return fmt.Errorf("loadcheck: creating map %d (%v, key %d, value %d, %d entries): %w",
		i, m.Type, m.KeySize, m.ValueSize, m.MaxEntries, errno)
}

func cString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// Capability numbers (linux/capability.h).
const (
	capSysAdmin = 21
	capBPF      = 39
)

// effectiveCaps returns the effective capability set of the process.
func effectiveCaps() (uint64, bool) {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0, false
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "CapEff:"); ok {
			c, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			return c, err == nil
		}
	}
	return 0, false
}

// privilegeHint explains why bpf(2) may have said EPERM.
func privilegeHint() string {
	var parts []string
	if caps, ok := effectiveCaps(); ok {
		switch {
		case caps&(1<<capBPF) != 0 && caps&(1<<capSysAdmin) == 0:
			parts = append(parts, "CAP_BPF is held, but loading most program types also needs CAP_PERFMON or CAP_NET_ADMIN (Linux 5.8+)")
		case caps&(1<<capBPF|1<<capSysAdmin) == 0:
			parts = append(parts, "the process has neither CAP_BPF nor CAP_SYS_ADMIN (run as root, or grant CAP_BPF, CAP_PERFMON and CAP_NET_ADMIN)")
		}
	}
	if b, err := os.ReadFile("/proc/sys/kernel/unprivileged_bpf_disabled"); err == nil {
		if v := strings.TrimSpace(string(b)); v != "0" {
			parts = append(parts, "kernel.unprivileged_bpf_disabled="+v+" forbids bpf(2) without privilege")
		}
	}
	if len(parts) == 0 {
		parts = append(parts, "permission denied; check capabilities, RLIMIT_MEMLOCK (Linux before 5.11), seccomp and LSM policy")
	}
	return strings.Join(parts, "; ")
}

// LoadSocketFilter attaches the classic program prog to a fresh socket with
// SO_ATTACH_FILTER and reports whether the kernel accepted it. The socket is
// closed right away, so nothing is filtered afterwards. Rejection is
// Result{Loaded: false} with the errno (usually EINVAL); there is no log.
//
// Programs of more than 65535 instructions cannot be expressed in a
// sock_fprog and fail with an error. A program of the maximum length
// (4096) can be refused with ENOMEM, as the filter is charged to the
// socket's option memory (net.core.optmem_max).
func LoadSocketFilter(prog []cbpf.RawInstruction) (Result, error) {
	res := newResult()
	if len(prog) > 0xffff {
		return res, fmt.Errorf("loadcheck: %d instructions do not fit a sock_fprog", len(prog))
	}
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return res, fmt.Errorf("loadcheck: socket: %w", err)
	}
	defer func() { _ = unix.Close(fd) }()
	filters := make([]unix.SockFilter, len(prog))
	for i, ins := range prog {
		filters[i] = unix.SockFilter{Code: ins.Op, Jt: ins.Jt, Jf: ins.Jf, K: ins.K}
	}
	fprog := unix.SockFprog{Len: uint16(len(prog))}
	if len(filters) > 0 {
		fprog.Filter = &filters[0]
	}
	err = unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &fprog)
	runtime.KeepAlive(filters)
	if err == nil {
		res.Loaded = true
		return res, nil
	}
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return res, fmt.Errorf("loadcheck: SO_ATTACH_FILTER: %w", err)
	}
	res.Errno = errno
	return res, nil
}
