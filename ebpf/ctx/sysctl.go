package ctx

import (
	"bytes"
	"fmt"
	"strings"
)

// Sysctl is the context of a BPF_PROG_TYPE_CGROUP_SYSCTL program, struct
// bpf_sysctl: a read or write of a file under /proc/sys. The program reads
// the name of the sysctl and its current value through the helpers
// bpf_sysctl_get_name and bpf_sysctl_get_current_value, and for a write the
// value that user space is writing through bpf_sysctl_get_new_value. It can
// replace that value with bpf_sysctl_set_new_value and change the position
// the write lands at by storing to file_pos.
//
// The program returns 1 to allow the access and 0 to refuse it with EPERM,
// see [CgroupVerdict]. After the run, [Sysctl.FilePos] and
// [Sysctl.NewValue] hold what the program left.
type Sysctl struct {
	// Write is the write field: true for a write to the file, false for a
	// read. The program cannot change it.
	Write bool

	// FilePos is the file_pos field, the position in the file that the
	// read or write starts at. The program may change it.
	FilePos uint32

	// Name is the full name of the sysctl, the path below /proc/sys with
	// slashes, for example "net/ipv4/ip_local_port_range". The base name is
	// the part after the last slash.
	Name string

	// Current is the value as a read of the file presents it, newline
	// included. Empty means the value is unavailable (a sysctl that is
	// not initialised and whose read fails with EIO), which the helper
	// reports as -EINVAL.
	Current []byte

	// New is the value user space writes, before any program replaces it.
	// It is only used when Write is set.
	New []byte

	repl     []byte
	replaced bool
}

var _ Context = (*Sysctl)(nil)

// BaseName returns the part of [Sysctl.Name] after its last slash.
func (s *Sysctl) BaseName() string {
	return s.Name[strings.LastIndexByte(s.Name, '/')+1:]
}

// NewValue returns the value that a write goes on with after the run: what
// bpf_sysctl_set_new_value stored if a program called it, else [Sysctl.New].
// replaced says which of the two it is. The result aliases the context.
func (s *Sysctl) NewValue() (val []byte, replaced bool) {
	if s.replaced {
		return s.repl, true
	}
	return s.New, false
}

// SetNewValue replaces the new value with a copy of b, as
// bpf_sysctl_set_new_value does once it has checked the length. A later
// [Sysctl.NewValue] and bpf_sysctl_get_new_value return b.
func (s *Sysctl) SetNewValue(b []byte) {
	s.repl = bytes.Clone(b)
	s.replaced = true
}

// Layout returns the layout of struct bpf_sysctl.
func (*Sysctl) Layout() *Layout { return sysctlLayout }

// Packet returns nil: the context has no packet.
func (*Sysctl) Packet() ([]byte, bool) { return nil, false }

func (s *Sysctl) word(off uint32) uint32 {
	switch off {
	case sysctlWrite:
		if s.Write {
			return 1
		}
	case sysctlFilePos:
		return s.FilePos
	}
	return 0
}

// Load returns the little-endian value of size bytes at off.
func (s *Sysctl) Load(off, size uint32) (Value, error) {
	if off >= sysctlSize || off+size > sysctlSize {
		return Value{}, fmt.Errorf("%w: bpf_sysctl load of %d bytes at %d", ErrAccess, size, off)
	}
	return Value{V: loadWords(s.word, off, size)}, nil
}

// Store writes the low size bytes of v at off. Only file_pos takes a store.
func (s *Sysctl) Store(off, size uint32, v uint64) error {
	if off < sysctlFilePos || off+size > sysctlSize {
		return fmt.Errorf("%w: bpf_sysctl store of %d bytes at %d", ErrAccess, size, off)
	}
	storeWords(s.word, func(_, w uint32) { s.FilePos = w }, off, size, v)
	return nil
}
