//go:build linux

package guest

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// Prepare sets up what Tetragon expects from a host and the guest init does
// not provide: state directories and the loopback interface.
func Prepare() error {
	for _, d := range []string{"/var/run/tetragon", "/var/lib/tetragon", "/var/log/tetragon", "/etc", "/run", OutDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	if _, err := os.Stat("/etc/hostname"); err != nil {
		_ = os.WriteFile("/etc/hostname", []byte("tvm\n"), 0o644)
	}
	_ = unix.Sethostname([]byte("tvm"))
	// The list of active security modules is in securityfs. A kernel without it
	// has none to list.
	if _, err := os.Stat(LSMPath); err != nil {
		_ = unix.Mount("securityfs", "/sys/kernel/security", "securityfs", 0, "")
	}
	if err := loopbackUp(); err != nil {
		return fmt.Errorf("lo up: %w", err)
	}
	return nil
}

func loopbackUp() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	ifr, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		return err
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	return unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr)
}
