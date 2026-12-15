//go:build linux && (amd64 || arm64 || riscv64)

package loadcheck_test

import (
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf/cbpf"
	"github.com/tehmaze/bpf/seccomp"
	"github.com/tehmaze/bpf/seccomp/policy"
)

// The policy language lowers the argument rules of a document with the
// declared width of each argument, which is what keeps the upper half of the
// register out of them (the premise is the one of oracle_seccomp_width_linux_test.go).
// These tests compile documents of the language, install the program in a
// child process of the VM, and ask the kernel what it does with the calls.

// policyBPF compiles one document of the language for the architecture of the
// machine.
func policyBPF(t *testing.T, doc *policy.Document) []cbpf.RawInstruction {
	t.Helper()

	c, err := doc.Compile(policy.Target{Architectures: []string{nativeArch(t).String()}})
	if err != nil {
		t.Fatal(err)
	}

	prog, err := c.BPF()
	if err != nil {
		t.Fatal(err)
	}

	return prog
}

func policyDoc(t *testing.T, rules string) *policy.Document {
	t.Helper()

	const head = "apiVersion: seccomp.tehmaze.github.io/v1alpha1\nkind: SeccompPolicy\nmetadata:\n  name: width\nspec:\n  defaultAction: Allow\n  rules:\n"

	f, err := policy.Parse([]byte(head+rules), policy.ParseOptions{Filename: "width.yaml"})
	if err != nil {
		t.Fatal(err)
	}

	if err := f.Validate(policy.Target{Architectures: []string{nativeArch(t).String()}}).Err(); err != nil {
		t.Fatal(err)
	}

	return f.Documents[0]
}

// TestOracleSeccompPolicyWidth is the upper-bits bypass at the level of the
// language: a deny rule on the family of socket, written without a width, is
// compiled with the declared 32 bits of the argument and holds against
// socket(0x100000001), which the kernel takes for AF_UNIX; written with width:
// 64 it has the hole the library's default leaves, so the kernel, not our
// reading of the rules, shows the default is what closes it.
func TestOracleSeccompPolicyWidth(t *testing.T) {
	needSeccomp(t)

	// An unfiltered child tells whether this kernel ignores the high word.
	open := socketUnderFilter(t, []cbpf.RawInstruction{{Op: 0x06, K: uint32(seccomp.ActAllow)}})
	if open[0] != 0 || open[1] != 0 {
		t.Skipf("this environment cannot create AF_UNIX sockets (or ignores their high bits): socket(1) = %v, socket(0x100000001) = %v", open[0], open[1])
	}

	deny := func(extra string) string {
		return `
    - syscalls: [socket]
      matchArgs:
        - index: 0
          operator: Equal
          values: [AF_UNIX]
` + extra + `      action: Errno
      argError: EACCES
`
	}

	for _, tc := range []struct {
		name string
		doc  *policy.Document
		want []syscall.Errno
	}{
		// AF_UNIX, with the upper half set, with the upper word all ones, and AF_INET.
		{"default width", policyDoc(t, deny("")), []syscall.Errno{syscall.EACCES, syscall.EACCES, syscall.EACCES, 0}},
		{"width 64", policyDoc(t, deny("          width: 64\n")), []syscall.Errno{syscall.EACCES, 0, 0, 0}},
		{"width 32", policyDoc(t, deny("          width: 32\n")), []syscall.Errno{syscall.EACCES, syscall.EACCES, syscall.EACCES, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := socketUnderFilter(t, policyBPF(t, tc.doc))

			for i, f := range widthFamilies {
				if got[i] != tc.want[i] {
					t.Errorf("socket(%#x): errno %v, want %v", f, got[i], tc.want[i])
				}
			}
		})
	}
}

// TestOracleSeccompPolicyBaseline installs the baseline of the language and
// the kernel agrees with its argument rules: the families it allows work, the
// others and the calls with garbage in the upper half fail with EAFNOSUPPORT.
// It also shows the compiled baseline loads on this kernel.
func TestOracleSeccompPolicyBaseline(t *testing.T) {
	needSeccomp(t)

	f, err := policy.Builtin("internet-facing-daemon")
	if err != nil {
		t.Fatal(err)
	}

	got := socketUnderFilter(t, policyBPF(t, f.Documents[0]))

	// The baseline allows AF_UNIX and AF_INET; a family that is not one of
	// them, however the upper half looks, is not allowed: its rule is a
	// NotEqual on the whole register.
	want := []syscall.Errno{0, syscall.EAFNOSUPPORT, syscall.EAFNOSUPPORT, 0}

	for i, fam := range widthFamilies {
		if got[i] != want[i] {
			t.Errorf("socket(%#x) under the baseline: errno %v, want %v", fam, got[i], want[i])
		}
	}
}

// TestOracleSeccompPolicyConstants asks the kernel of the machine what the constants
// of the generated tables for its architecture mean, with calls that fail or
// work only if the value is the kernel's.
func TestOracleSeccompPolicyConstants(t *testing.T) {
	arch := nativeArch(t)

	c := func(name string) uintptr {
		v, ok := policy.Constant(name, arch)
		if !ok {
			t.Fatalf("%s is not defined on %s", name, arch)
		}

		return uintptr(v)
	}

	// openat of a file with O_DIRECTORY fails with ENOTDIR; of a directory
	// it works. AT_FDCWD is the descriptor of the working directory.
	path, _ := syscall.BytePtrFromString("/proc/self/exe")
	root, _ := syscall.BytePtrFromString("/")

	if fd, _, e := unix.Syscall6(unix.SYS_OPENAT, c("AT_FDCWD"), uintptr(unsafe.Pointer(path)), c("O_RDONLY")|c("O_DIRECTORY"), 0, 0, 0); e != syscall.ENOTDIR {
		t.Errorf("openat(AT_FDCWD, a file, O_DIRECTORY) = %d, %v; want ENOTDIR (O_DIRECTORY %#x, AT_FDCWD %#x)", fd, e, c("O_DIRECTORY"), c("AT_FDCWD"))
	}

	fd, _, e := unix.Syscall6(unix.SYS_OPENAT, c("AT_FDCWD"), uintptr(unsafe.Pointer(root)), c("O_RDONLY")|c("O_DIRECTORY")|c("O_CLOEXEC"), 0, 0, 0)
	if e != 0 {
		t.Fatalf("openat(AT_FDCWD, /, O_DIRECTORY|O_CLOEXEC): %v", e)
	}

	// O_CLOEXEC is the flag FD_CLOEXEC shows: F_GETFD tells.
	if flags, _, e := unix.Syscall(unix.SYS_FCNTL, fd, c("F_GETFD"), 0); e != 0 || flags&1 == 0 {
		t.Errorf("fcntl(F_GETFD) = %d, %v after O_CLOEXEC (value %#x)", flags, e, c("O_CLOEXEC"))
	}

	_, _, _ = unix.Syscall(unix.SYS_CLOSE, fd, 0, 0)

	// A socket with SOCK_NONBLOCK is non-blocking: F_GETFL has O_NONBLOCK.
	s, _, e := unix.Syscall(unix.SYS_SOCKET, c("AF_UNIX"), c("SOCK_STREAM")|c("SOCK_NONBLOCK")|c("SOCK_CLOEXEC"), 0)
	if e != 0 {
		t.Fatalf("socket(AF_UNIX, SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC): %v", e)
	}

	if flags, _, e := unix.Syscall(unix.SYS_FCNTL, s, c("F_GETFL"), 0); e != 0 || flags&c("O_NONBLOCK") == 0 {
		t.Errorf("fcntl(F_GETFL) = %#x, %v after SOCK_NONBLOCK (%#x); want O_NONBLOCK (%#x)", flags, e, c("SOCK_NONBLOCK"), c("O_NONBLOCK"))
	}

	_, _, _ = unix.Syscall(unix.SYS_CLOSE, s, 0, 0)

	// An unknown family is EAFNOSUPPORT: AF_MAX is not one.
	if _, _, e := unix.Syscall(unix.SYS_SOCKET, c("AF_MAX"), c("SOCK_STREAM"), 0); e != syscall.EAFNOSUPPORT {
		t.Errorf("socket(AF_MAX) = %v, want EAFNOSUPPORT (AF_MAX %d)", e, c("AF_MAX"))
	}

	// The personality is PER_LINUX; asking for 0xffffffff asks.
	if p, _, e := unix.Syscall(unix.SYS_PERSONALITY, 0xffffffff, 0, 0); e != 0 || p&0xff != c("PER_LINUX") {
		t.Errorf("personality(0xffffffff) = %#x, %v; want PER_LINUX", p, e)
	}

	// An anonymous private mapping works with the flags of the table, and a
	// write-execute one is a mapping of the kernel's PROT bits too.
	addr, _, e := unix.Syscall6(unix.SYS_MMAP, 0, 4096, c("PROT_READ")|c("PROT_WRITE"), c("MAP_PRIVATE")|c("MAP_ANONYMOUS"), ^uintptr(0), 0)
	if e != 0 {
		t.Fatalf("mmap(PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS): %v", e)
	}

	if _, _, e := unix.Syscall(unix.SYS_MPROTECT, addr, 4096, c("PROT_READ")); e != 0 {
		t.Errorf("mprotect(PROT_READ): %v", e)
	}

	_, _, _ = unix.Syscall(unix.SYS_MUNMAP, addr, 4096, 0)

	// PR_GET_NO_NEW_PRIVS answers 0 or 1: an unknown option is EINVAL.
	if r, _, e := unix.Syscall6(unix.SYS_PRCTL, c("PR_GET_NO_NEW_PRIVS"), 0, 0, 0, 0, 0); e != 0 || r > 1 {
		t.Errorf("prctl(PR_GET_NO_NEW_PRIVS) = %d, %v", r, e)
	}

	if _, _, e := unix.Syscall6(unix.SYS_PRCTL, c("PR_GET_DUMPABLE"), 0, 0, 0, 0, 0); e != 0 {
		t.Errorf("prctl(PR_GET_DUMPABLE): %v", e)
	}

}
