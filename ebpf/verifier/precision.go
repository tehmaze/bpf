package verifier

import "github.com/tehmaze/bpf"

// since reports whether the target kernel has the behaviour that Linux
// introduced in release major.minor. A set without a kernel version is the
// latest kernel.
func (c *config) since(major, minor uint16) bool {
	v := c.features.Kernel()
	return v.IsZero() || v.AtLeast(bpf.KernelVersion{Major: major, Minor: minor})
}

// tracksDivMod reports whether the kernel keeps bounds through division and
// modulo (Linux 7.0 on). Older kernels treat the result as an unknown
// scalar.
func (c *config) tracksDivMod() bool { return c.since(7, 0) }
