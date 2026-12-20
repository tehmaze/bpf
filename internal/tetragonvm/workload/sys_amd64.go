//go:build linux && amd64

package workload

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

// unlinkCall is unlink(2) of path.
func unlinkCall(path *byte) sysCall {
	return sysCall{"unlink", unix.SYS_UNLINK, []uintptr{uintptr(unsafe.Pointer(path))}}
}

// openCall is open(2) of path.
func openCall(path *byte, flags, mode uintptr) sysCall {
	return sysCall{"open", unix.SYS_OPEN, []uintptr{uintptr(unsafe.Pointer(path)), flags, mode}}
}

// dup2Call is dup2(2).
func dup2Call(oldfd, newfd uintptr) sysCall {
	return sysCall{"dup2", unix.SYS_DUP2, []uintptr{oldfd, newfd}}
}
