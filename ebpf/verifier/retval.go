package verifier

import (
	"math"
	"math/bits"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier/internal/scalar"
)

// Kernel versions at which the return value rules changed.
var (
	// bindRangeSince is the release from which bind4 and bind6 programs of
	// cgroup_sock_addr may return 0 to 3: NOT_SET, ALLOW, DENY and a
	// bind-with-no-port-conflict-check bit.
	bindRangeSince = bpf.KernelVersion{Major: 5, Minor: 15}

	// egressRangeSince is the release from which a cgroup_skb egress
	// program may return 0 to 3, the NET_XMIT_* congestion codes.
	egressRangeSince = bpf.KernelVersion{Major: 5, Minor: 19}

	// boundsRetvalSince is the release whose log words the check as a
	// comparison of the register's bounds. Before it the check was
	// "var_off is a subset of the tnum of the range".
	boundsRetvalSince = bpf.KernelVersion{Major: 6, Minor: 12}
)

// retRange is the interval of values a program may return.
type retRange struct {
	lo, hi int64

	// sub32 compares the bounds of the low 32 bits, as Linux 6.18 does
	// for the int that an LSM hook returns.
	sub32 bool

	// soft leaves a value outside the range unjudged instead of
	// rejecting it: the oracle shows that the kernel takes the range, not
	// that it refuses the rest.
	soft bool
}

// retvalRange returns the range the kernel enforces on the R0 of the main
// program at EXIT, and false for a program type that may return anything.
func retvalRange(p *Program, c *config) (retRange, bool) {
	v := c.features.Kernel()
	atLeast := func(k bpf.KernelVersion) bool { return v.IsZero() || v.AtLeast(k) }
	switch p.Type {
	case progs.TypeSockOps:
		return retRange{lo: 0, hi: 1, soft: true}, true
	case progs.TypeCgroupSKB:
		if p.AttachType == progs.AttachCgroupInetEgress && atLeast(egressRangeSince) {
			return retRange{lo: 0, hi: 3}, true
		}
		return retRange{lo: 0, hi: 1}, true
	case progs.TypeCgroupSock, progs.TypeCgroupDevice, progs.TypeCgroupSysctl,
		progs.TypeCgroupSockopt, progs.TypeSKLookup, progs.TypeNetfilter:
		return retRange{lo: 0, hi: 1}, true
	case progs.TypeCgroupSockAddr:
		switch p.AttachType {
		case progs.AttachCgroupInet4Bind, progs.AttachCgroupInet6Bind:
			if atLeast(bindRangeSince) {
				return retRange{lo: 0, hi: 3}, true
			}
		case progs.AttachCgroupUDP4Recvmsg, progs.AttachCgroupUDP6Recvmsg, progs.AttachCgroupUnixRecvmsg,
			progs.AttachCgroupInet4Getpeername, progs.AttachCgroupInet6Getpeername, progs.AttachCgroupUnixGetpeername,
			progs.AttachCgroupInet4Getsockname, progs.AttachCgroupInet6Getsockname, progs.AttachCgroupUnixGetsockname:
			return retRange{lo: 1, hi: 1}, true
		}
		return retRange{lo: 0, hi: 1}, true
	}
	return retRange{}, false
}

// tnumRange is the smallest tnum that holds every value of [lo, hi].
func tnumRange(lo, hi uint64) scalar.Tnum {
	n := bits.Len64(lo ^ hi)
	if n >= 64 {
		return scalar.TnumUnknown()
	}
	delta := uint64(1)<<n - 1
	return scalar.Tnum{Value: lo &^ delta, Mask: delta}
}

// checkReturn applies the return value range of the program type to R0 at
// the EXIT of the main program.
func (w *walker) checkReturn(ret *regState) error {
	r, ok := retvalRange(w.p, w.c)
	if w.trace != nil {
		r, ok = w.trace.retRange(w.p, w.c)
	}
	if !ok {
		return nil
	}
	if ret.Type != Scalar {
		return errf(KindReturn, "At program exit the register R0 is not a known value (%s)", ptrNames[ret.Type])
	}
	s := ret.Var
	var within bool
	if r.sub32 {
		// A 64-bit range that fits the low half bounds it too, which the
		// scalar does not work out where the range includes both -1 and 0.
		within = int64(s.S32Min) >= r.lo && int64(s.S32Max) <= r.hi ||
			r.lo >= math.MinInt32 && r.hi <= math.MaxInt32 && s.SMin >= r.lo && s.SMax <= r.hi
	} else if v := w.c.features.Kernel(); v.IsZero() || v.AtLeast(boundsRetvalSince) {
		within = s.SMin >= r.lo && s.SMax <= r.hi
	} else {
		within = s.Var.In(tnumRange(uint64(r.lo), uint64(r.hi)))
	}
	if within {
		return nil
	}
	if w.trace != nil && w.p.Type == progs.TypeLSM && !r.sub32 && int64(s.S32Min) >= r.lo && int64(s.S32Max) <= r.hi {
		// An lsm hook that returns an errno from a 32-bit register, such as
		// w0 = -13: Linux 6.12 took it in an oracle run (the selftest
		// vfs_accept inode_rename) and 6.18 judges the low half. No run
		// tells how the releases between compare it.
		return notImpl("a 32-bit return value outside [%d, %d] from a %v program", r.lo, r.hi, w.p.Type)
	}
	if r.soft {
		return notImpl("a return value outside [%d, %d] from a %v program", r.lo, r.hi, w.p.Type)
	}
	if _, isConst := s.IsConst(); !isConst && s.SMin == -1<<63 && s.SMax == 1<<63-1 {
		return errf(KindReturn, "At program exit the register R0 has unknown scalar value should have been in [%d, %d]", r.lo, r.hi)
	}
	return errf(KindReturn, "At program exit the register R0 has smin=%d smax=%d should have been in [%d, %d]",
		s.SMin, s.SMax, r.lo, r.hi)
}
