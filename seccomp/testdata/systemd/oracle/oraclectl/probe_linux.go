//go:build linux

package main

import (
	"fmt"
	"syscall"
)

// probe makes a few system calls with arguments that fail by themselves and
// prints the errno of each, in the form "NAME ERRNO-NAME". Run under a filter
// that denies a call with EPERM it prints EPERM for it; run without one,
// the call fails with something else (or succeeds, as getpid does).
func probe() error {
	calls := []struct {
		name string
		nr   uintptr
		args [3]uintptr
	}{
		{"mount", syscall.SYS_MOUNT, [3]uintptr{0, 0, 0}},
		{"reboot", syscall.SYS_REBOOT, [3]uintptr{0, 0, 0}},
		{"swapoff", syscall.SYS_SWAPOFF, [3]uintptr{0, 0, 0}},
		{"settimeofday", syscall.SYS_SETTIMEOFDAY, [3]uintptr{0, 0, 0}},
		{"getpid", syscall.SYS_GETPID, [3]uintptr{}},
	}

	for _, c := range calls {
		_, _, errno := syscall.Syscall6(c.nr, c.args[0], c.args[1], c.args[2], 0, 0, 0)

		fmt.Printf("%s %s\n", c.name, errnoName(errno))
	}

	return nil
}

func errnoName(e syscall.Errno) string {
	switch e {
	case 0:
		return "ok"
	case syscall.EPERM:
		return "EPERM"
	case syscall.ENOSYS:
		return "ENOSYS"
	case syscall.EINVAL:
		return "EINVAL"
	case syscall.EFAULT:
		return "EFAULT"
	case syscall.ENOENT:
		return "ENOENT"
	}

	return fmt.Sprintf("errno-%d", int(e))
}
