//go:build linux && (amd64 || arm64 || riscv64)

package loadcheck_test

import (
	"syscall"
	"testing"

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

// widthFamilies are the socket families the child tries, in this order.
var widthFamilies = []uint64{
	0x1,                   // AF_UNIX
	0x1_0000_0001,         // AF_UNIX to the kernel, not to a 64-bit comparison
	0xffff_ffff_0000_0001, // the same with a high word of ones
	0x2,                   // AF_INET, which no filter denies
}

// socketUnderFilter installs prog in a child and returns the errno of
// socket(family, SOCK_STREAM, 0) for each of widthFamilies (errno 0 is a
// socket).
func socketUnderFilter(t *testing.T, prog []cbpf.RawInstruction) []syscall.Errno {
	t.Helper()
	calls := make([]sysCall, len(widthFamilies))
	for i, family := range widthFamilies {
		calls[i] = sysCall{nr: unix.SYS_SOCKET, args: [6]uint64{family, unix.SOCK_STREAM}}
	}
	return errnosUnderFilters(t, [][]cbpf.RawInstruction{prog}, calls)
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
