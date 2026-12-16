// Command scall makes one raw Linux system call and reports the result. It
// is the helper of the group tests (grouptests.yaml): a block entry that has
// no ordinary command, such as init_module or io_setup, names the call and
// harmless arguments, and the test reads the errno back.
//
//	scall NAME [ARG ...]
//
// An ARG is an integer (decimal, 0x hex, negative allowed), null (0),
// str:TEXT (a pointer to the NUL-terminated text) or buf:N (a pointer to N
// zero bytes). The output is "NAME: ok ret=N" with exit status 0, or
// "NAME: EPERM (Operation not permitted)" with exit status 1. Status 2 is a
// usage error. The call numbers are those of this module's tables for the
// architecture the helper was built for.
//
// SAFETY: the callers choose arguments that fail before they act, or that
// are harmless; the tests run it in a container with a seccomp profile.
package main

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"github.com/tehmaze/bpf/seccomp"
)

var errnoNames = map[syscall.Errno]string{
	1: "EPERM", 2: "ENOENT", 3: "ESRCH", 4: "EINTR", 5: "EIO", 9: "EBADF", 11: "EAGAIN",
	12: "ENOMEM", 13: "EACCES", 14: "EFAULT", 16: "EBUSY", 17: "EEXIST", 19: "ENODEV",
	20: "ENOTDIR", 22: "EINVAL", 25: "ENOTTY", 34: "ERANGE", 38: "ENOSYS", 61: "ENODATA",
	75: "EOVERFLOW", 93: "EPROTONOSUPPORT", 95: "EOPNOTSUPP", 97: "EAFNOSUPPORT",
}

func main() {
	if len(os.Args) < 2 || len(os.Args) > 8 {
		fmt.Fprintln(os.Stderr, "usage: scall NAME [ARG ...]")
		os.Exit(2)
	}

	name := os.Args[1]

	arch := seccomp.ArchX86_64
	if runtime.GOARCH == "arm64" {
		arch = seccomp.ArchAARCH64
	}

	nr, ok := arch.Syscall(name)
	if !ok {
		fmt.Printf("%s: no such call on %s\n", name, runtime.GOARCH)
		os.Exit(2)
	}

	var (
		args [6]uintptr
		keep [][]byte
	)

	for i, s := range os.Args[2:] {
		if i == len(args) {
			fmt.Fprintln(os.Stderr, "scall: too many arguments")
			os.Exit(2)
		}

		switch {
		case s == "null":
		case strings.HasPrefix(s, "str:"):
			b := append([]byte(s[4:]), 0)
			keep = append(keep, b)
			args[i] = uintptr(unsafe.Pointer(&b[0]))
		case strings.HasPrefix(s, "buf:"):
			n, err := strconv.Atoi(s[4:])
			if err != nil || n < 1 || n > 1<<16 {
				fmt.Fprintf(os.Stderr, "scall: bad buffer %q\n", s)
				os.Exit(2)
			}

			b := make([]byte, n)
			keep = append(keep, b)
			args[i] = uintptr(unsafe.Pointer(&b[0]))
		default:
			v, err := strconv.ParseInt(s, 0, 64)
			if err != nil {
				u, uerr := strconv.ParseUint(s, 0, 64)
				if uerr != nil {
					fmt.Fprintf(os.Stderr, "scall: bad argument %q\n", s)
					os.Exit(2)
				}

				v = int64(u)
			}

			args[i] = uintptr(v)
		}
	}

	ret, _, e := syscall.Syscall6(uintptr(nr), args[0], args[1], args[2], args[3], args[4], args[5])
	runtime.KeepAlive(keep)

	if e != 0 {
		label, known := errnoNames[e]
		if !known {
			label = "errno" + strconv.Itoa(int(e))
		}

		fmt.Printf("%s: %s (%s)\n", name, label, e.Error())
		os.Exit(1)
	}

	fmt.Printf("%s: ok ret=%d\n", name, ret)
}
