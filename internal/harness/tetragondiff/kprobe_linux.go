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

const (
	kprobePMU = "/sys/bus/event_source/devices/kprobe"
	uprobePMU = "/sys/bus/event_source/devices/uprobe"
)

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

// errNoPMU is the error of a kernel without the event source of a probe.
var errNoPMU = errors.New("the kernel lacks the event source")

// attachKprobe attaches the loaded program to the kernel function sym as a
// kprobe, or as a kretprobe, through the kprobe PMU, on CPU 0 for every
// process. The returned descriptor detaches the program when it is closed.
func attachKprobe(progFD int, sym string, ret bool) (int, error) {
	return attachPMU(kprobePMU, progFD, sym, 0, ret)
}

// attachPMU attaches the loaded kprobe-type program through the event source
// in the directory pmu (kprobe or uprobe): name is the symbol of a kprobe or
// the path of a uprobe, offset the offset into it, and ret selects the return
// probe. The probe is for CPU 0 and every process. The returned descriptor
// detaches the program when it is closed.
func attachPMU(pmu string, progFD int, name string, offset uint64, ret bool) (int, error) {
	tb, err := os.ReadFile(pmu + "/type")
	if err != nil {
		return -1, fmt.Errorf("%w: %w", errNoPMU, err)
	}
	typ, err := strconv.ParseUint(strings.TrimSpace(string(tb)), 10, 32)
	if err != nil {
		return -1, fmt.Errorf("the type of the event source %s: %w", pmu, err)
	}
	var config uint64
	if ret {
		// The format file says which bit of config selects a return probe,
		// "config:0" on current kernels.
		fb, err := os.ReadFile(pmu + "/format/retprobe")
		if err != nil {
			return -1, fmt.Errorf("the return probe format of %s: %w", pmu, err)
		}
		bit, ok := strings.CutPrefix(strings.TrimSpace(string(fb)), "config:")
		n, perr := strconv.ParseUint(bit, 10, 6)
		if !ok || perr != nil {
			return -1, fmt.Errorf("the return probe format %q is not config:N", strings.TrimSpace(string(fb)))
		}
		config = 1 << n
	}
	cname, err := unix.BytePtrFromString(name)
	if err != nil {
		return -1, err
	}
	attr := unix.PerfEventAttr{
		Type:   uint32(typ),
		Size:   uint32(unsafe.Sizeof(unix.PerfEventAttr{})),
		Config: config,
		Ext1:   uint64(uintptr(unsafe.Pointer(cname))), // config1: the symbol or the path
		Ext2:   offset,                                 // config2: the offset
	}
	fd, err := unix.PerfEventOpen(&attr, -1, 0, -1, unix.PERF_FLAG_FD_CLOEXEC)
	runtime.KeepAlive(cname)
	if err != nil {
		return -1, fmt.Errorf("perf_event_open of the probe on %s: %w", name, err)
	}
	if err := unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_SET_BPF, progFD); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("attaching the program to %s: %w", name, err)
	}
	if err := unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_ENABLE, 0); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("enabling the probe on %s: %w", name, err)
	}
	return fd, nil
}
