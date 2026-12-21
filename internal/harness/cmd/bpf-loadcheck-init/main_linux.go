//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf/internal/harness/vmrun"
)

func main() {
	code := run()
	syscall.Sync()
	// RESTART, not POWER_OFF: it works without ACPI, and qemu -no-reboot
	// exits on it.
	_ = syscall.Reboot(syscall.LINUX_REBOOT_CMD_RESTART)
	// Not reached on success; if it is, the kernel panics when we exit.
	os.Exit(code)
}

func mount(src, dst, typ string) {
	_ = os.MkdirAll(dst, 0o755)
	if err := syscall.Mount(src, dst, typ, 0, ""); err != nil {
		// Not fatal: an old kernel may lack tracefs or cgroup2, and the
		// tests are expected to skip what they cannot do.
		fmt.Printf("%s mount %s on %s: %v\n", vmrun.Marker, typ, dst, err)
	}
}

func run() int {
	mount("proc", "/proc", "proc")
	mount("sysfs", "/sys", "sysfs")
	mount("devtmpfs", "/dev", "devtmpfs")
	mount("tmpfs", "/tmp", "tmpfs")
	mount("bpf", "/sys/fs/bpf", "bpf")
	mount("securityfs", "/sys/kernel/security", "securityfs")
	mount("debugfs", "/sys/kernel/debug", "debugfs")
	mount("tracefs", "/sys/kernel/tracing", "tracefs")
	mount("cgroup2", "/sys/fs/cgroup", "cgroup2")

	// Pre-5.11 kernels charge BPF memory to RLIMIT_MEMLOCK.
	inf := ^uint64(0)
	_ = syscall.Setrlimit(8, &syscall.Rlimit{Cur: inf, Max: inf}) // RLIMIT_MEMLOCK

	rel, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	fmt.Printf("\n%s START %s\n", vmrun.Marker, strings.TrimSpace(string(rel)))

	raw, err := os.ReadFile(vmrun.SpecPath)
	if err != nil {
		return fail("read spec: %v", err)
	}
	var spec vmrun.Spec
	if err := json.Unmarshal(raw, &spec); err != nil {
		return fail("parse spec: %v", err)
	}
	if len(spec.Argv) == 0 {
		return fail("empty argv")
	}

	cmd := exec.Command(spec.Argv[0], spec.Argv[1:]...)
	cmd.Dir = spec.Dir
	cmd.Env = append([]string{"PATH=/", "HOME=/tmp", "TMPDIR=/tmp"}, spec.Env...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	code, msg := 0, ""
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		switch {
		case errors.As(err, &ee):
			code, msg = ee.ExitCode(), ee.String()
			if code < 0 {
				code = 255
			}
		default:
			code, msg = 127, err.Error()
		}
	}

	files := append([]string(nil), spec.Files...)
	for _, d := range spec.Dirs {
		_ = filepath.WalkDir(d, func(p string, e fs.DirEntry, err error) error {
			if err == nil && e.Type().IsRegular() {
				files = append(files, p)
			}
			return nil
		})
	}
	out, done := dataPort()
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			fmt.Printf("%s NOFILE %s %v\n", vmrun.Marker, f, err)
			continue
		}
		if err := vmrun.Frame(out, f, data); err != nil {
			fmt.Printf("%s NOFILE %s %v\n", vmrun.Marker, f, err)
		}
	}
	done()
	fmt.Printf("\n%s EXIT %d %s\n", vmrun.Marker, code, msg)
	return code
}

// dataPort returns where to send the files: the second serial port, which the
// kernel does not print to, or the console if the guest has none. done waits until the port has sent
// everything, since the restart that follows would cut it off.
func dataPort() (out *os.File, done func()) {
	// O_NONBLOCK keeps the open from waiting for a carrier.
	fd, err := unix.Open("/dev/ttyS1", unix.O_WRONLY|unix.O_NOCTTY|unix.O_NONBLOCK, 0)
	if err != nil {
		return os.Stdout, func() {}
	}
	if err := unix.SetNonblock(fd, false); err != nil {
		_ = unix.Close(fd)
		return os.Stdout, func() {}
	}
	// Raw output: no newline translation, no flow control.
	if t, err := unix.IoctlGetTermios(fd, unix.TCGETS); err == nil {
		t.Oflag &^= unix.OPOST
		t.Cflag &^= unix.CRTSCTS
		t.Cflag |= unix.CLOCAL
		_ = unix.IoctlSetTermios(fd, unix.TCSETS, t)
	}
	f := os.NewFile(uintptr(fd), "/dev/ttyS1")
	// A ttyS device without a UART behind it opens fine and then fails every
	// write with EIO, so try one.
	if _, err := f.Write([]byte("\n")); err != nil {
		_ = f.Close()
		return os.Stdout, func() {}
	}
	return f, func() {
		_ = unix.IoctlSetInt(fd, unix.TCSBRK, 1) // tcdrain
		_ = f.Close()
	}
}

func fail(format string, a ...any) int {
	fmt.Printf("\n%s EXIT 126 init: %s\n", vmrun.Marker, fmt.Sprintf(format, a...))
	return 126
}
