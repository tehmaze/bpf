//go:build linux && (amd64 || arm64)

package workload

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf/internal/tetragonvm/scenario"
)

// nsFiles maps the namespace types of Tetragon's export to the files under
// /proc/<pid>/ns.
var nsFiles = []struct{ key, file string }{
	{"uts", "uts"}, {"ipc", "ipc"}, {"mnt", "mnt"}, {"pid", "pid"},
	{"pid_for_children", "pid_for_children"}, {"net", "net"}, {"time", "time"},
	{"time_for_children", "time_for_children"}, {"cgroup", "cgroup"}, {"user", "user"},
}

// capNames lists the Linux capabilities by number.
var capNames = []string{
	"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_FOWNER",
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

// nsInum reads the inode number of a namespace link such as "uts:[4026531838]".
func nsInum(path string) (uint64, error) {
	l, err := os.Readlink(path)
	if err != nil {
		return 0, err
	}
	open, end := strings.IndexByte(l, '['), strings.LastIndexByte(l, ']')
	if open < 0 || end < open {
		return 0, fmt.Errorf("%s: unexpected link %q", path, l)
	}
	return strconv.ParseUint(l[open+1:end], 10, 64)
}

// capsOfThread returns the permitted, effective and inheritable sets of the
// calling thread.
func capsOfThread() (permitted, effective, inheritable uint64, err error) {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return 0, 0, 0, err
	}
	join := func(f func(unix.CapUserData) uint32) uint64 {
		return uint64(f(data[1]))<<32 | uint64(f(data[0]))
	}
	return join(func(d unix.CapUserData) uint32 { return d.Permitted }),
		join(func(d unix.CapUserData) uint32 { return d.Effective }),
		join(func(d unix.CapUserData) uint32 { return d.Inheritable }), nil
}

// snapshot records the namespaces and capability sets of the calling thread
// in the report. The caller holds the OS thread.
func (r *recorder) snapshot() error {
	st := &scenario.ThreadState{NS: map[string]scenario.Namespace{}}
	for _, n := range nsFiles {
		inum, err := nsInum("/proc/thread-self/ns/" + n.file)
		if err != nil {
			// Older kernels lack some types, such as time.
			continue
		}
		host, err := nsInum("/proc/1/ns/" + n.file)
		st.NS[n.key] = scenario.Namespace{Inum: inum, IsHost: err == nil && host == inum}
	}
	p, e, i, err := capsOfThread()
	if err != nil {
		return err
	}
	st.CapMasks = scenario.CapMasks{
		Permitted:   fmt.Sprintf("%#x", p),
		Effective:   fmt.Sprintf("%#x", e),
		Inheritable: fmt.Sprintf("%#x", i),
	}
	r.state = st
	return nil
}

// capMaskOf parses a list of capability names or numbers joined by "|", or
// "all".
func capMaskOf(s string) (uint64, error) {
	if s == "all" {
		return ^uint64(0), nil
	}
	var mask uint64
	for _, name := range strings.Split(s, "|") {
		name = strings.ToUpper(strings.TrimSpace(name))
		if !strings.HasPrefix(name, "CAP_") {
			if _, err := strconv.Atoi(name); err != nil {
				name = "CAP_" + name
			}
		}
		bit := -1
		if n, err := strconv.Atoi(name); err == nil && n >= 0 && n < 64 {
			bit = n
		}
		for j, c := range capNames {
			if c == name {
				bit = j
			}
		}
		if bit < 0 {
			return 0, usage("unknown capability %q", name)
		}
		mask |= 1 << uint(bit)
	}
	return mask, nil
}

// doCapsetDrop removes capabilities from the permitted, effective and
// inheritable sets of the calling thread with capset(2), or from the
// effective set only, then runs another subcommand on that thread, so that a
// policy that compares the capabilities of the process with those it had at
// exec sees them differ.
func doCapsetDrop(r *recorder, op string, a []string) error {
	if len(a) < 2 {
		return usage("%s <CAP_X>[|CAP_Y...]|all <subcommand> [args...]", op)
	}
	drop, err := capMaskOf(a[0])
	if err != nil {
		return err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return err
	}
	keep := [2]uint32{^uint32(drop), ^uint32(drop >> 32)}
	for i := range data {
		data[i].Effective &= keep[i]
		if op == "capset-drop" {
			data[i].Permitted &= keep[i]
			data[i].Inheritable &= keep[i]
		}
	}
	// The thread id of the caller; zero means the calling thread.
	hdr.Pid = 0
	r.sys("capset", unix.SYS_CAPSET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data[0])))
	runtime.KeepAlive(&hdr)
	runtime.KeepAlive(&data)
	if r.calls[len(r.calls)-1].Errno != 0 {
		return nil
	}
	if err := r.snapshot(); err != nil {
		return err
	}
	return run(r, a[1], a[2:])
}
