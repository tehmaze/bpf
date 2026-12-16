// Command bpfload loads one trivial eBPF program and closes it. It is the
// helper of the ssh-shell workload suites: the development baseline allows
// the bpf system call, the production and staging baselines refuse it.
//
// The program is a socket filter of two instructions, r0 = 0 and exit. It
// reads and writes nothing and is never attached; the file descriptor is
// closed right after the load, which frees the program. The output is
// "bpfload: ok" with exit status 0, or "bpfload: <error>" with status 1, for
// example "bpfload: operation not permitted".
package main

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The program: mov r0, 0 and exit, two 8-byte instructions of the eBPF
// encoding. The registers, the offsets and the immediates are zero, so the
// instructions are their opcodes and the byte order does not matter. They are
// package variables so that the pointers stay valid across the call.
var (
	insns   = [2][8]byte{{0xb7}, {0x95}}
	license = [...]byte{'G', 'P', 'L', 0}
)

func main() {
	// The leading fields of union bpf_attr for BPF_PROG_LOAD.
	var attr struct {
		progType uint32
		insnCnt  uint32
		insns    uint64
		license  uint64
		logLevel uint32
		logSize  uint32
		logBuf   uint64
		kernVer  uint32
		flags    uint32
	}

	attr.progType = unix.BPF_PROG_TYPE_SOCKET_FILTER
	attr.insnCnt = uint32(len(insns))
	attr.insns = uint64(uintptr(unsafe.Pointer(&insns[0])))
	attr.license = uint64(uintptr(unsafe.Pointer(&license[0])))

	fd, _, errno := unix.Syscall(unix.SYS_BPF, unix.BPF_PROG_LOAD, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr))
	if errno != 0 {
		fmt.Fprintf(os.Stderr, "bpfload: %v\n", errno)
		os.Exit(1)
	}

	if err := unix.Close(int(fd)); err != nil {
		fmt.Fprintf(os.Stderr, "bpfload: close: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("bpfload: ok")
}
