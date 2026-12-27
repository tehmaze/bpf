package verifier

import (
	"math"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier/internal/scalar"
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

// tracksXor reports whether the kernel keeps bounds through exclusive or
// (Linux 5.10 on). Linux 5.4 makes the result unknown, constants included.
func (c *config) tracksXor() bool { return c.since(5, 10) }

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

// rangeByUMax reports whether the kernel takes the range of the packet
// pointers that share an ID from the upper bound of the one compared with
// pkt_end, and checks an access against the upper bound of the pointer used,
// while the arithmetic may tighten those bounds by different amounts (Linux
// 7.1 and 7.2, fixed in 7.3).
func (c *config) rangeByUMax() bool { return c.since(7, 1) && !c.since(7, 3) }

// privateStackMin is the stack use from which a function of a program that
// may have private stacks gets one.
const privateStackMin = 64

// privateStack reports whether the JIT gives the functions of a program of
// type t that use privateStackMin bytes of stack or more a stack of their
// own, outside the combined limit of a call chain: tracing programs on
// x86_64 from Linux 6.13. A set without an architecture counts as x86_64.
func (c *config) privateStack(t progs.Type) bool {
	switch t {
	case progs.TypeKprobe, progs.TypeTracepoint, progs.TypePerfEvent, progs.TypeRawTracepoint:
	default:
		return false
	}
	if a := c.features.Arch(); a != "" && a != "x86_64" {
		return false
	}
	return c.since(6, 13)
}

// stackOpts returns the stack behaviours of the target kernel.
func (w *walker) stackOpts() stackOpts {
	return stackOpts{
		boundSpill:   w.c.since(5, 10),
		unknownSpill: w.c.since(6, 12),
		forgetZeros:  w.c.since(5, 10) && !w.c.since(6, 6),
		narrowSpill:  w.c.since(6, 6),
		wideFill:     w.c.since(6, 12),
		keepZero:     w.c.since(6, 12),
		mixedZero:    !w.c.since(6, 6) || w.c.since(7, 3),
		bufferSpill:  w.c.since(7, 3),
		insnSpill:    w.c.since(7, 3),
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

// assignFillID gives a spilled scalar an ID before a load of size bytes at off
// reads it back, so that the stack copy and the register are narrowed together.
// Linux 7.0 and later do so for loads of 4 and 8 bytes. In 7.0 the load has to
// be as large as the store was.
func (w *walker) assignFillID(s *stackState, off, size int) {
	if !w.c.since(7, 0) || size < 4 || off >= 0 || -off > s.limit || off%slotSize != 0 {
		return
	}
	slot := s.slotOf(off)
	r, stored := s.spills[slot], int(s.sizes[slot])
	if r == nil || r.Type != Scalar || r.ID != 0 || isKnown(r) || r.Cut || size > stored || size < stored && !w.c.since(7, 1) {
		return
	}
	if size == 4 && r.Var.UMax > math.MaxUint32 {
		return
	}
	linked := *r
	linked.ID = w.newID()
	s.spills[slot] = &linked
}

// release is the set of behaviours that differ between kernel releases and
// that the walk reproduces. It is computed once from the target kernel.
type release struct {
	// rangeBranch: a comparison with == or != (and a bit test) that the
	// value ranges prove impossible prunes the path (Linux 6.6 on). Older
	// kernels prune only when both operands are single values.
	rangeBranch bool

	// excludeEnds: a != or == test against a single value removes that value
	// from the end of the other operand's range (Linux 6.12 on).
	excludeEnds bool

	// endBounds: the byte-swap and endianness instructions keep what is
	// known about the operand (Linux 6.18 on). Older kernels yield an
	// unknown scalar.
	endBounds bool

	// negBounds: negation keeps what is known about the operand (Linux
	// 6.18 on). Linux 6.12 yields an unknown scalar.
	negBounds bool

	// nullByReg: a register that holds zero works as the null operand of a
	// null check, not only the immediate 0 (Linux 7.1 on).
	nullByReg bool

	// exactLoops: the infinite loop check compares states exactly (Linux
	// 6.12 on). Older kernels compare by range.
	exactLoops bool

	// neededOnly: states are compared by the scalars that a safety check
	// relied on (Linux 5.3 on, in a privileged program). The others count
	// in full on older kernels.
	neededOnly bool

	// anyFrame: the infinite loop check takes stack pointers into
	// different frames for the same (Linux 7.1 and 7.2).
	anyFrame bool
}

// quirks returns the scalar-package view of the release.
func (r release) quirks() scalar.Quirks {
	return scalar.Quirks{RangeBranch: r.rangeBranch, ExcludeEnds: r.excludeEnds, EndBounds: r.endBounds}
}

func releaseFor(c *config) release {
	return release{
		rangeBranch: c.since(6, 6),
		excludeEnds: c.since(6, 12),
		endBounds:   c.since(6, 18),
		negBounds:   c.since(6, 18),
		nullByReg:   c.since(7, 1),
		exactLoops:  c.since(6, 12),
		neededOnly:  c.privileged && c.since(5, 3),
		anyFrame:    c.since(7, 1) && !c.since(7, 3),
	}
}
