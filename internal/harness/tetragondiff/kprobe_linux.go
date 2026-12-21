//go:build linux

package tetragondiff

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

const kprobePMU = "/sys/bus/event_source/devices/kprobe"

// SyscallPrefix is the prefix of the symbol of a system call on the
// architecture the program runs on: the wrappers of x86_64 and arm64 kernels
// are __x64_sys_* and __arm64_sys_*.
func SyscallPrefix() (string, error) {
	switch runtime.GOARCH {
	case "amd64":
		return "__x64_", nil
	case "arm64":
		return "__arm64_", nil
	}
	return "", fmt.Errorf("no system call prefix known for %s", runtime.GOARCH)
}

// Symbol is the kernel symbol a hook attaches to.
func Symbol(call string, syscall bool) (string, error) {
	if !syscall {
		return call, nil
	}
	pre, err := SyscallPrefix()
	return pre + call, err
}

// errNoKprobePMU is the error of a kernel without the kprobe event source.
var errNoKprobePMU = errors.New("the kernel has no kprobe PMU")

// attachKprobe attaches the loaded program to the kernel function sym as a
// kprobe, or as a kretprobe, through the kprobe PMU, on CPU 0 for every
// process. The returned descriptor detaches the program when it is closed.
func attachKprobe(progFD int, sym string, ret bool) (int, error) {
	tb, err := os.ReadFile(kprobePMU + "/type")
	if err != nil {
		return -1, fmt.Errorf("%w: %w", errNoKprobePMU, err)
	}
	typ, err := strconv.ParseUint(strings.TrimSpace(string(tb)), 10, 32)
	if err != nil {
		return -1, fmt.Errorf("the type of the kprobe PMU: %w", err)
	}
	var config uint64
	if ret {
		// The format file says which bit of config selects a return probe,
		// "config:0" on current kernels.
		fb, err := os.ReadFile(kprobePMU + "/format/retprobe")
		if err != nil {
			return -1, fmt.Errorf("the return probe format of the kprobe PMU: %w", err)
		}
		bit, ok := strings.CutPrefix(strings.TrimSpace(string(fb)), "config:")
		n, perr := strconv.ParseUint(bit, 10, 6)
		if !ok || perr != nil {
			return -1, fmt.Errorf("the return probe format %q is not config:N", strings.TrimSpace(string(fb)))
		}
		config = 1 << n
	}
	name, err := unix.BytePtrFromString(sym)
	if err != nil {
		return -1, err
	}
	attr := unix.PerfEventAttr{
		Type:   uint32(typ),
		Size:   uint32(unsafe.Sizeof(unix.PerfEventAttr{})),
		Config: config,
		Ext1:   uint64(uintptr(unsafe.Pointer(name))), // config1: the symbol
		Ext2:   0,                                     // config2: the offset
	}
	fd, err := unix.PerfEventOpen(&attr, -1, 0, -1, unix.PERF_FLAG_FD_CLOEXEC)
	runtime.KeepAlive(name)
	if err != nil {
		return -1, fmt.Errorf("perf_event_open of the kprobe on %s: %w", sym, err)
	}
	if err := unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_SET_BPF, progFD); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("attaching the program to %s: %w", sym, err)
	}
	if err := unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_ENABLE, 0); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("enabling the kprobe on %s: %w", sym, err)
	}
	return fd, nil
}
