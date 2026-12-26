// Command oraclectl is the small helper of the systemd oracle (see ../gen.sh).
//
// It has four jobs. It is static and dependency-free, so that gen.sh can build
// it on the host and copy it into any distro container:
//
//	oraclectl sleeper ARCH FILE   write a tiny static ELF that sleeps forever
//	oraclectl dump PID            dump the seccomp filters of PID
//	oraclectl probe               call mount, reboot and a few more, print errnos
//	oraclectl mdwe                print the flags of prctl(PR_GET_MDWE) of itself
//
// The sleeper is what a fixture unit runs. A normal binary would die under
// a strict SystemCallFilter before it got to sleep (the dynamic loader alone
// needs openat and fstat), so the sleeper is a few machine instructions that
// only call nanosleep, which systemd always allows (its @default group).
//
// dump attaches to PID with PTRACE_ATTACH and reads every classic BPF filter
// with PTRACE_SECCOMP_GET_FILTER, oldest filter first (index 0 is the first
// one installed), the order the kernel indexes them in. It prints one block per filter:
//
//	filter INDEX COUNT
//	0123456789abcdef      (one sock_filter, 8 bytes in the tracee's byte order)
//
// It exits with status 3 when PID has no seccomp filter.
package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"syscall"
	"unsafe"
)

// ptraceSeccompGetFilter is PTRACE_SECCOMP_GET_FILTER from <linux/ptrace.h>.
const ptraceSeccompGetFilter = 0x420c

// wall is __WALL: wait for any child, also those of other thread groups.
const wall = 0x40000000

// exitNoFilter is the exit status of dump for a process without a filter.
const exitNoFilter = 3

var errNoFilter = errors.New("no seccomp filter")

func main() {
	if len(os.Args) < 2 {
		usage()
	}

	var err error

	switch os.Args[1] {
	case "sleeper":
		if len(os.Args) != 4 {
			usage()
		}

		err = writeSleeper(os.Args[2], os.Args[3])
	case "dump":
		if len(os.Args) != 3 {
			usage()
		}

		err = dump(os.Args[2])
	case "probe":
		err = probe()
	case "mdwe":
		err = mdwe()
	default:
		usage()
	}

	if err != nil {
		fmt.Fprintln(os.Stderr, "oraclectl:", err)

		if errors.Is(err, errNoFilter) {
			os.Exit(exitNoFilter)
		}

		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: oraclectl sleeper aarch64|x86_64 FILE | oraclectl dump PID | oraclectl probe | oraclectl mdwe")
	os.Exit(2)
}

// dump prints the filters of pid.
func dump(arg string) error {
	pid, err := strconv.Atoi(arg)
	if err != nil {
		return err
	}

	// ptrace requests must all come from the thread that attached.
	runtime.LockOSThread()

	if err := syscall.PtraceAttach(pid); err != nil {
		return fmt.Errorf("attach: %w", err)
	}

	defer syscall.PtraceDetach(pid) //nolint:errcheck // best effort

	var ws syscall.WaitStatus
	if _, err := syscall.Wait4(pid, &ws, wall, nil); err != nil {
		return fmt.Errorf("wait: %w", err)
	}

	for i := 0; ; i++ {
		// With a nil buffer the kernel returns the number of instructions.
		n, _, errno := syscall.Syscall6(syscall.SYS_PTRACE, ptraceSeccompGetFilter, uintptr(pid), uintptr(i), 0, 0, 0)
		if errno == syscall.ENOENT && i > 0 {
			return nil
		}

		// The kernel answers EINVAL for a process that is not in filter mode.
		if errno == syscall.EINVAL && i == 0 {
			return fmt.Errorf("pid %d: %w", pid, errNoFilter)
		}

		if errno != 0 {
			return fmt.Errorf("get filter %d: %w", i, errno)
		}

		buf := make([]byte, int(n)*8)
		if _, _, errno := syscall.Syscall6(syscall.SYS_PTRACE, ptraceSeccompGetFilter, uintptr(pid), uintptr(i), uintptr(unsafe.Pointer(&buf[0])), 0, 0); errno != 0 {
			return fmt.Errorf("read filter %d: %w", i, errno)
		}

		fmt.Printf("filter %d %d\n", i, n)

		for off := 0; off < len(buf); off += 8 {
			fmt.Printf("%x\n", buf[off:off+8])
		}
	}
}

// writeSleeper writes the sleeper ELF for arch to file.
func writeSleeper(arch, file string) error {
	var (
		machine uint16
		code    []byte
	)

	ts := make([]byte, 16) // struct timespec { tv_sec = 3600, tv_nsec = 0 }
	binary.LittleEndian.PutUint64(ts, 3600)

	switch arch {
	case "aarch64":
		machine = 183 // EM_AARCH64
		words := []uint32{
			0x100000a0, // adr x0, ts (5 instructions ahead)
			0xd2800001, // mov x1, #0
			0xd2800ca8, // mov x8, #101 (nanosleep)
			0xd4000001, // svc #0
			0x17fffffc, // b start
		}
		for _, w := range words {
			code = binary.LittleEndian.AppendUint32(code, w)
		}
	case "x86_64":
		machine = 62 // EM_X86_64
		code = []byte{
			0x48, 0x8d, 0x3d, 0x0b, 0x00, 0x00, 0x00, // lea rdi, [rip+11] (ts)
			0x31, 0xf6, // xor esi, esi
			0xb8, 0x23, 0x00, 0x00, 0x00, // mov eax, 35 (nanosleep)
			0x0f, 0x05, // syscall
			0xeb, 0xee, // jmp start
		}
	default:
		return fmt.Errorf("unknown architecture %q", arch)
	}

	code = append(code, ts...)

	const (
		base     = 0x400000
		ehdrSize = 64
		phdrSize = 56
		hdrSize  = ehdrSize + phdrSize
	)

	var b []byte

	b = append(b, 0x7f, 'E', 'L', 'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0) // ELF64, little endian, SYSV
	b = binary.LittleEndian.AppendUint16(b, 2)                             // ET_EXEC
	b = binary.LittleEndian.AppendUint16(b, machine)
	b = binary.LittleEndian.AppendUint32(b, 1)                         // EV_CURRENT
	b = binary.LittleEndian.AppendUint64(b, base+hdrSize)              // entry
	b = binary.LittleEndian.AppendUint64(b, ehdrSize)                  // program header offset
	b = binary.LittleEndian.AppendUint64(b, 0)                         // no section headers
	b = binary.LittleEndian.AppendUint32(b, 0)                         // flags
	b = binary.LittleEndian.AppendUint16(b, ehdrSize)                  // ELF header size
	b = binary.LittleEndian.AppendUint16(b, phdrSize)                  // program header size
	b = binary.LittleEndian.AppendUint16(b, 1)                         // one program header
	b = binary.LittleEndian.AppendUint16(b, 0)                         // section header size
	b = binary.LittleEndian.AppendUint16(b, 0)                         // no section headers
	b = binary.LittleEndian.AppendUint16(b, 0)                         // no string table
	b = binary.LittleEndian.AppendUint32(b, 1)                         // PT_LOAD
	b = binary.LittleEndian.AppendUint32(b, 5)                         // PF_R | PF_X
	b = binary.LittleEndian.AppendUint64(b, 0)                         // file offset
	b = binary.LittleEndian.AppendUint64(b, base)                      // virtual address
	b = binary.LittleEndian.AppendUint64(b, base)                      // physical address
	b = binary.LittleEndian.AppendUint64(b, uint64(hdrSize+len(code))) // file size
	b = binary.LittleEndian.AppendUint64(b, uint64(hdrSize+len(code))) // memory size
	b = binary.LittleEndian.AppendUint64(b, 0x1000)                    // alignment
	b = append(b, code...)

	return os.WriteFile(file, b, 0o755) //nolint:gosec // an executable by design
}
