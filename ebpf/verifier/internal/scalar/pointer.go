package scalar

import (
	"math"
	"math/bits"

	"github.com/tehmaze/bpf/ebpf"
)

// PtrALU returns the offset of a pointer that had off added (ebpf.ALUAdd) or
// subtracted (ebpf.ALUSub), as the kernel bounds it. The known bits are those
// of [ALU]. The bounds differ when an operation may wrap: the kernel then
// forgets the range where ALU keeps it if both ends wrap.
func PtrALU(op ebpf.ALUOp, ptr, off Scalar) Scalar {
	ptr, off = settle(ptr), settle(off)
	var t Tnum
	var lo, hi uint64
	var slo, shi int64
	var wrapped, swrapped bool
	if op == ebpf.ALUSub {
		t = ptr.Var.Sub(off.Var)
		lo, hi = ptr.UMin-off.UMax, ptr.UMax-off.UMin
		wrapped = ptr.UMin < off.UMax
		var o1, o2 int
		slo, o1 = subOvf(ptr.SMin, off.SMax)
		shi, o2 = subOvf(ptr.SMax, off.SMin)
		swrapped = o1 != 0 || o2 != 0
	} else {
		t = ptr.Var.Add(off.Var)
		var c1, c2 uint64
		lo, c1 = bits.Add64(ptr.UMin, off.UMin, 0)
		hi, c2 = bits.Add64(ptr.UMax, off.UMax, 0)
		wrapped = c1 != 0 || c2 != 0
		var o1, o2 int
		slo, o1 = addOvf(ptr.SMin, off.SMin)
		shi, o2 = addOvf(ptr.SMax, off.SMax)
		swrapped = o1 != 0 || o2 != 0
	}
	if wrapped {
		lo, hi = 0, math.MaxUint64
	}
	r := open(t, lo, hi)
	if !swrapped {
		r.SMin, r.SMax = slo, shi
	}
	return settle(r)
}
