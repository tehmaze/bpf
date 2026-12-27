package main

import (
	"runtime"
	"syscall"

	"github.com/tehmaze/bpf/seccomp"
)

// machineName is the hardware name of uname(2), "" when it fails.
func machineName() string {
	var u syscall.Utsname
	if err := syscall.Uname(&u); err != nil {
		return ""
	}

	return cString(u.Machine[:])
}

// cString reads a NUL terminated string; the element type of Utsname depends
// on the architecture.
func cString[T int8 | uint8](s []T) string {
	b := make([]byte, 0, len(s))

	for _, c := range s {
		if c == 0 {
			break
		}

		b = append(b, byte(c))
	}

	return string(b)
}

// probeSeccompFlag calls seccomp(SECCOMP_SET_MODE_FILTER, flags, NULL). A
// filter is never passed, so none can be installed.
func probeSeccompFlag(flags uintptr) syscall.Errno {
	// The number of the call of this program, which may be a 32-bit one on
	// a 64-bit kernel.
	self := host{machine: runtime.GOARCH}

	arch, ok := self.arch()
	if !ok {
		return syscall.EOPNOTSUPP
	}

	nr, ok := arch.Syscall("seccomp")
	if !ok || arch == seccomp.ArchX32 {
		return syscall.EOPNOTSUPP
	}

	const setModeFilter = 1

	_, _, errno := syscall.RawSyscall(uintptr(nr), setModeFilter, flags, 0)

	return errno
}
