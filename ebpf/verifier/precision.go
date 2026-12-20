package verifier

import (
	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
)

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

// linksScalars reports whether the kernel gives the copies of a scalar one
// ID and refines them together when a branch narrows one of them (Linux
// 5.10 on).
func (c *config) linksScalars() bool { return c.since(5, 10) }

// linksOffsets reports whether a copy that was moved by a positive constant
// with a 64-bit addition stays linked to its source (Linux 6.12 on).
func (c *config) linksOffsets() bool { return c.since(6, 12) }

// linksAnyOffset reports whether the link survives every constant addition
// and subtraction, 32-bit ones included. The oracle shows Linux 6.18 and 7.0
// and later doing so, while 6.19.12 behaves like 6.12.
func (c *config) linksAnyOffset() bool {
	v := c.features.Kernel()
	return v.IsZero() || v.AtLeast(bpf.KernelVersion{Major: 7}) || v == bpf.KernelVersion{Major: 6, Minor: 18}
}

// linksSubregCopies reports whether a 32-bit move of a value that fits in 32
// bits links the copy to its source (Linux 6.6 on).
func (c *config) linksSubregCopies() bool { return c.since(6, 6) }

// infersNotNull reports whether a comparison of a maybe-null pointer with a
// non-null one tells the null check of the first (Linux 6.6 on).
func (c *config) infersNotNull() bool { return c.since(6, 6) }

// stackOpts returns the stack behaviours of the target kernel.
func (w *walker) stackOpts() stackOpts {
	return stackOpts{
		constSpill:  w.c.since(5, 10),
		narrowSpill: w.c.since(6, 6),
		wideFill:    w.c.since(6, 12),
	}
}

// assignSpillID gives a scalar that a store spills to the stack an ID, so
// that the stack copy and the register are narrowed together (Linux 6.12
// on).
func (w *walker) assignSpillID(st *verifierState, in *ebpf.Instruction) {
	f := st.cur()
	if !w.c.since(6, 12) || f.Regs[in.Dst].Type != PtrToStack {
		return
	}
	r := &f.Regs[in.Src]
	if r.Type == Scalar && r.ID == 0 && !isKnown(r) {
		r.ID = w.newID()
	}
}
