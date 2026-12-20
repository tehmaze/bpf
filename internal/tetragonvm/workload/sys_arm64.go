//go:build linux && arm64

package workload

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

// arm64 has no unlink, open or dup2: the kernel offers only unlinkat,
// openat and dup3, which is what libc's functions of the same names call
// there. The calls are reported under those names.

// unlinkCall is unlinkat(2) of path relative to the working directory.
func unlinkCall(path *byte) sysCall {
	return sysCall{"unlinkat", unix.SYS_UNLINKAT, []uintptr{cwd(), uintptr(unsafe.Pointer(path)), 0}}
}

// openCall is openat(2) of path relative to the working directory.
func openCall(path *byte, flags, mode uintptr) sysCall {
	return sysCall{"openat", unix.SYS_OPENAT, []uintptr{cwd(), uintptr(unsafe.Pointer(path)), flags, mode}}
}

// dup2Call is dup3(2). Where oldfd and newfd are equal dup3 fails with
// EINVAL and dup2 succeeds, so that case is a fcntl(F_GETFD), which fails
// with EBADF for a closed descriptor as dup2 does.
func dup2Call(oldfd, newfd uintptr) sysCall {
	if oldfd == newfd {
		return sysCall{"fcntl", unix.SYS_FCNTL, []uintptr{oldfd, uintptr(unix.F_GETFD)}}
	}
	return sysCall{"dup3", unix.SYS_DUP3, []uintptr{oldfd, newfd, 0}}
}

// cwd is AT_FDCWD as a syscall argument; a negative constant does not convert
// to uintptr.
func cwd() uintptr {
	fd := unix.AT_FDCWD
	return uintptr(fd)
}
