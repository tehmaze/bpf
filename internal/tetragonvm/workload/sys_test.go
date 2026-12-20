//go:build linux && (amd64 || arm64)

package workload

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// TestArchCalls makes the three calls whose form differs by architecture.
func TestArchCalls(t *testing.T) {
	f := filepath.Join(t.TempDir(), "f")
	p, err := unix.BytePtrFromString(f)
	if err != nil {
		t.Fatal(err)
	}

	var last unix.Errno
	var lastName string
	sys := func(name string, trap uintptr, a ...uintptr) int64 {
		var arg [6]uintptr
		copy(arg[:], a)
		ret, _, errno := unix.Syscall6(trap, arg[0], arg[1], arg[2], arg[3], arg[4], arg[5])
		last, lastName = errno, name
		if errno != 0 {
			return -1
		}
		return int64(ret)
	}
	failsWith := func(want unix.Errno) bool { return last == want }

	if fd := openCall(p, uintptr(unix.O_RDONLY), 0).do(sys); fd != -1 || !failsWith(unix.ENOENT) {
		t.Fatalf("%s of a missing file: fd %d, errno %v", lastName, fd, last)
	}
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	fd := openCall(p, uintptr(unix.O_RDONLY), 0).do(sys)
	if fd < 0 {
		t.Fatalf("%s: errno %v", lastName, last)
	}
	defer func() { _ = unix.Close(int(fd)) }()

	if got := dup2Call(uintptr(fd), uintptr(fd)+100).do(sys); got != fd+100 {
		t.Errorf("%s onto a free descriptor = %d (errno %v), want %d", lastName, got, last, fd+100)
	}
	_ = unix.Close(int(fd) + 100)
	if dup2Call(uintptr(fd), uintptr(fd)).do(sys) < 0 {
		t.Errorf("%s onto itself failed: %v", lastName, last)
	}
	if dup2Call(9999, 9998).do(sys) != -1 || !failsWith(unix.EBADF) {
		t.Errorf("%s of a closed descriptor: errno %v, want EBADF", lastName, last)
	}

	if unlinkCall(p).do(sys) < 0 {
		t.Errorf("%s: errno %v", lastName, last)
	}
	if unlinkCall(p).do(sys) != -1 || !failsWith(unix.ENOENT) {
		t.Errorf("%s of a missing file: errno %v, want ENOENT", lastName, last)
	}
}
