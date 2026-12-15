//go:build linux && (amd64 || arm64 || riscv64)

package loadcheck_test

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf/cbpf"
	"github.com/tehmaze/bpf/seccomp"
)

// The kernel takes the family of socket(2) as an int and ignores the upper
// half of the 64-bit register, but a seccomp filter sees all of it. This
// oracle installs filters that deny socket(AF_UNIX) in a child process and
// makes the calls the filter has to judge: it checks the premise (the kernel
// still creates an AF_UNIX socket for 0x100000001) and that a condition of
// seccomp.Cond.Width 32 closes the hole the default width leaves.

const widthChildEnv = "LOADCHECK_SECCOMP_WIDTH_CHILD"

// widthFamilies are the socket families the child tries, in this order.
var widthFamilies = []uint64{
	0x1,                   // AF_UNIX
	0x1_0000_0001,         // AF_UNIX to the kernel, not to a 64-bit comparison
	0xffff_ffff_0000_0001, // the same with a high word of ones
	0x2,                   // AF_INET, which no filter denies
}

func init() {
	if os.Getenv(widthChildEnv) == "1" {
		os.Exit(widthChild())
	}
}

// widthChild reads a filter from stdin, installs it on its own thread and
// reports the errno of socket(family, SOCK_STREAM, 0) for each of
// widthFamilies, one "family errno" pair per line (errno 0 is a socket).
func widthChild() int {
	data := make([]byte, 0, 1024)
	buf := make([]byte, 1024)
	for {
		n, err := os.Stdin.Read(buf)
		data = append(data, buf[:n]...)
		if err != nil {
			break
		}
	}
	if len(data)%8 != 0 {
		fmt.Fprintln(os.Stderr, "bad program on stdin")
		return 2
	}
	filters := make([]unix.SockFilter, len(data)/8)
	for i := range filters {
		b := data[8*i:]
		filters[i] = unix.SockFilter{Code: binary.NativeEndian.Uint16(b), Jt: b[2], Jf: b[3], K: binary.NativeEndian.Uint32(b[4:])}
	}
	prog := unix.SockFprog{Len: uint16(len(filters)), Filter: &filters[0]}

	// The filter belongs to this thread; the other calls stay on it.
	runtime.LockOSThread()
	if _, _, e := unix.RawSyscall(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0); e != 0 {
		fmt.Fprintln(os.Stderr, "no_new_privs:", e)
		return 2
	}
	if _, _, e := unix.RawSyscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, 0, uintptr(unsafe.Pointer(&prog))); e != 0 {
		fmt.Fprintln(os.Stderr, "seccomp:", e)
		return 2
	}
	errnos := make([]syscall.Errno, len(widthFamilies))
	for i, family := range widthFamilies {
		fd, _, e := unix.RawSyscall(unix.SYS_SOCKET, uintptr(family), unix.SOCK_STREAM, 0)
		errnos[i] = e
		if e == 0 {
			_, _, _ = unix.RawSyscall(unix.SYS_CLOSE, fd, 0, 0)
		}
	}
	for i, family := range widthFamilies {
		fmt.Printf("%d %d\n", family, errnos[i])
	}
	return 0
}

// socketUnderFilter installs prog in a child and returns what each of
// widthFamilies got.
func socketUnderFilter(t *testing.T, prog []cbpf.RawInstruction) []syscall.Errno {
	t.Helper()
	input := make([]byte, 0, 8*len(prog))
	for _, ins := range prog {
		input = binary.NativeEndian.AppendUint16(input, ins.Op)
		input = append(input, ins.Jt, ins.Jf)
		input = binary.NativeEndian.AppendUint32(input, ins.K)
	}
	cmd := exec.Command("/proc/self/exe")
	cmd.Env = append(os.Environ(), widthChildEnv+"=1", "GOMAXPROCS=2", "GOGC=off", "GORACE=atexit_sleep_ms=0")
	cmd.Stdin = bytes.NewReader(input)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("child: %v (%s)", err, strings.TrimSpace(stderr.String()))
	}
	lines := strings.Fields(stdout.String())
	if len(lines) != 2*len(widthFamilies) {
		t.Fatalf("child said %q", stdout.String())
	}
	out := make([]syscall.Errno, len(widthFamilies))
	for i := range out {
		n, err := strconv.ParseUint(lines[2*i+1], 10, 32)
		if err != nil {
			t.Fatalf("child said %q: %v", stdout.String(), err)
		}
		out[i] = syscall.Errno(n)
	}
	return out
}

// TestOracleSeccompCondWidth compiles the deny rule with the default width
// and with width 32 and asks the kernel what the filters do.
func TestOracleSeccompCondWidth(t *testing.T) {
	needSeccomp(t)
	arch := nativeArch(t)
	denyUnix := func(width uint8) []cbpf.RawInstruction {
		p := &seccomp.Policy{
			DefaultAction: seccomp.ActAllow, Arches: []seccomp.Arch{arch},
			Rules: []seccomp.Rule{{
				Syscall: "socket", Action: seccomp.ActErrno(uint16(syscall.EACCES)),
				Conds: []seccomp.Cond{{Arg: 0, Op: seccomp.OpEqual, Value: 1, Width: width}},
			}},
		}
		prog, err := p.Compile()
		if err != nil {
			t.Fatal(err)
		}
		return prog
	}

	// An unfiltered child tells whether the kernel here ignores the high
	// word, which the rest depends on.
	open := socketUnderFilter(t, []cbpf.RawInstruction{{Op: 0x06, K: uint32(seccomp.ActAllow)}})
	if open[0] != 0 || open[1] != 0 {
		t.Skipf("this environment cannot create AF_UNIX sockets (or ignores their high bits): socket(1) = %v, socket(0x100000001) = %v", open[0], open[1])
	}

	t.Run("width 32", func(t *testing.T) {
		got := socketUnderFilter(t, denyUnix(32))
		want := []syscall.Errno{syscall.EACCES, syscall.EACCES, syscall.EACCES, 0}
		for i, f := range widthFamilies {
			if got[i] != want[i] {
				t.Errorf("socket(%#x): errno %v, want %v", f, got[i], want[i])
			}
		}
	})

	// The default width compares 64 bits, as libseccomp does: the high bit
	// gets past the rule, and the kernel makes the socket the rule denies.
	t.Run("default width", func(t *testing.T) {
		got := socketUnderFilter(t, denyUnix(0))
		want := []syscall.Errno{syscall.EACCES, 0, 0, 0}
		for i, f := range widthFamilies {
			if got[i] != want[i] {
				t.Errorf("socket(%#x): errno %v, want %v", f, got[i], want[i])
			}
		}
	})
}
