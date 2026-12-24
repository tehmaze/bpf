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

// int80 makes a system call of the 32-bit ABI with int 0x80, as a 32-bit
// program does; see sys_amd64.s.
func int80(nr, a1, a2, a3 uintptr) uintptr

// callC calls the function uprobeC, which takes and returns a value as a C
// function does, and returns n*2 + 1; see sys_amd64.s.
func callC(n uintptr) uintptr

// i386 numbers of the calls the helper makes through the 32-bit ABI.
const (
	i386Dup  = 41
	i386Dup2 = 63
)

// i386Calls reports whether this build can make system calls of the 32-bit
// ABI.
const i386Calls = true

// i386Sys makes the system call nr of the 32-bit ABI and records it under
// name, as r.sys does for the native one.
func (r *recorder) i386Sys(name string, nr uintptr, a ...uintptr) int64 {
	var arg [3]uintptr
	copy(arg[:], a)

	ret := int32(int80(nr, arg[0], arg[1], arg[2])) //nolint:gosec // the 32-bit result register.
	if ret < 0 && ret > -4096 {
		r.record(name, -1, unix.Errno(-ret))

		return -1
	}

	r.record(name, int64(ret), 0)

	return int64(ret)
}
