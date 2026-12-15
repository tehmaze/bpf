package bpf

import (
	"cmp"
	"fmt"
	"strconv"
	"strings"
)

// KernelVersion is a Linux kernel release, compared by major and minor
// number. The zero value means "the latest kernel": options that take a
// KernelVersion treat it as "no restrictions".
type KernelVersion struct {
	Major, Minor uint16
}

// IsZero reports whether v is the zero value (no target kernel).
func (v KernelVersion) IsZero() bool { return v == KernelVersion{} }

// Compare returns -1, 0 or +1 when v is older than, equal to or newer than
// w. The zero value compares as newer than every other version.
func (v KernelVersion) Compare(w KernelVersion) int {
	switch {
	case v == w:
		return 0
	case v.IsZero():
		return 1
	case w.IsZero():
		return -1
	}
	return cmp.Or(cmp.Compare(v.Major, w.Major), cmp.Compare(v.Minor, w.Minor))
}

// AtLeast reports whether v is w or newer. The zero value ("latest") is at
// least every version; only the zero value is at least the zero value.
func (v KernelVersion) AtLeast(w KernelVersion) bool { return v.Compare(w) >= 0 }

// String returns "major.minor", or "latest" for the zero value.
func (v KernelVersion) String() string {
	if v.IsZero() {
		return "latest"
	}
	return fmt.Sprintf("%d.%d", v.Major, v.Minor)
}

// ParseKernelVersion parses a kernel release such as "6.1", "5.10.0" or
// "6.1.0-18-amd64" (as printed by uname -r). Only the major and minor
// numbers are kept. "latest" and "" parse as the zero value.
func ParseKernelVersion(s string) (KernelVersion, error) {
	if s == "" || s == "latest" {
		return KernelVersion{}, nil
	}
	rel := s
	if i := strings.IndexFunc(rel, func(r rune) bool { return r != '.' && (r < '0' || r > '9') }); i >= 0 {
		rel = rel[:i]
	}
	parts := strings.Split(rel, ".")
	if len(parts) < 2 {
		return KernelVersion{}, fmt.Errorf("bpf: invalid kernel version %q", s)
	}
	major, err1 := strconv.ParseUint(parts[0], 10, 16)
	minor, err2 := strconv.ParseUint(parts[1], 10, 16)
	if err1 != nil || err2 != nil || major == 0 {
		return KernelVersion{}, fmt.Errorf("bpf: invalid kernel version %q", s)
	}
	return KernelVersion{Major: uint16(major), Minor: uint16(minor)}, nil
}
