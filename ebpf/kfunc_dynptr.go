package ebpf

import (
	"fmt"
	"slices"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
)

// The dynptr and cpumask kfuncs and the release that added each, as the
// verifier of package verifier gates the dynptr ones. A kfunc that is not in
// the table has no release the tables know.
var kfuncSince = map[string]bpf.KernelVersion{
	"bpf_cpumask_create":   {Major: 6, Minor: 3},
	"bpf_cpumask_acquire":  {Major: 6, Minor: 3},
	"bpf_cpumask_release":  {Major: 6, Minor: 3},
	"bpf_cpumask_set_cpu":  {Major: 6, Minor: 3},
	"bpf_cpumask_test_cpu": {Major: 6, Minor: 3},

	"bpf_dynptr_from_skb":      {Major: 6, Minor: 4},
	"bpf_dynptr_from_xdp":      {Major: 6, Minor: 4},
	"bpf_dynptr_slice":         {Major: 6, Minor: 4},
	"bpf_dynptr_slice_rdwr":    {Major: 6, Minor: 4},
	"bpf_dynptr_adjust":        {Major: 6, Minor: 5},
	"bpf_dynptr_is_null":       {Major: 6, Minor: 5},
	"bpf_dynptr_is_rdonly":     {Major: 6, Minor: 5},
	"bpf_dynptr_size":          {Major: 6, Minor: 5},
	"bpf_dynptr_clone":         {Major: 6, Minor: 5},
	"bpf_dynptr_from_skb_meta": {Major: 6, Minor: 18},
	"bpf_dynptr_memset":        {Major: 6, Minor: 18},
	"bpf_dynptr_copy":          {Major: 6, Minor: 18},

	"bpf_probe_read_user_dynptr":       {Major: 6, Minor: 18},
	"bpf_probe_read_kernel_dynptr":     {Major: 6, Minor: 18},
	"bpf_probe_read_user_str_dynptr":   {Major: 6, Minor: 18},
	"bpf_probe_read_kernel_str_dynptr": {Major: 6, Minor: 18},
}

// KfuncSince returns the first mainline release that has the dynptr or
// cpumask kfunc called name, and false for any other name. [WithKernel] rejects a call of
// the kfunc on an older target with an error wrapping
// [ErrUnsupportedByKernel].
func KfuncSince(name string) (bpf.KernelVersion, bool) {
	v, ok := kfuncSince[name]
	return v, ok
}

// gateKfunc checks a kfunc call against the release of the target.
func (c *config) gateKfunc(pc int, imm int32) error {
	if imm < 0 || int(imm) >= len(c.externs) {
		return nil // the structural checks report it
	}
	name := c.externs[imm].Name
	introduced, ok := kfuncSince[name]
	if !ok {
		return nil
	}
	if target, mainline := c.mainline(); !mainline || target.IsZero() || target.AtLeast(introduced) {
		return nil
	}
	return c.reject(pc, verdictAbsent, "kfunc "+name, introduced, true)
}

// The dynptr kfuncs are part of [DefaultKfuncs]. They share the model of the
// dynptr helpers (see [DefaultHelpers]): a struct bpf_dynptr on the program's
// stack, with a type, a size, an offset and a read-only flag. Each is gated
// by [WithKernel] to the release that added it, see [KfuncSince].
//
//	bpf_dynptr_from_skb       (skb, flags, ptr)       0, or -EINVAL (6.4)
//	bpf_dynptr_from_xdp       (xdp, flags, ptr)       0, or -EINVAL (6.4)
//	bpf_dynptr_from_skb_meta  (skb, flags, ptr)       0, or -EINVAL (6.18)
//	bpf_dynptr_slice          (ptr, off, buf, len)    pointer or NULL (6.4)
//	bpf_dynptr_slice_rdwr     (ptr, off, buf, len)    pointer or NULL (6.4)
//	bpf_dynptr_adjust         (ptr, start, end)       0, -EINVAL or -ERANGE (6.5)
//	bpf_dynptr_is_null        (ptr)                   1 or 0 (6.5)
//	bpf_dynptr_is_rdonly      (ptr)                   1 or 0 (6.5)
//	bpf_dynptr_size           (ptr)                   the size, or -EINVAL (6.5)
//	bpf_dynptr_clone          (ptr, clone)            0, or -EINVAL (6.5)
//	bpf_dynptr_memset         (ptr, off, size, val)   0, -EINVAL or -E2BIG (6.18)
//	bpf_dynptr_copy           (dst, doff, src, soff, size) 0, -EINVAL or -E2BIG (6.18)
//	bpf_probe_read_{user,kernel}[_str]_dynptr (ptr, off, size, addr) (6.18)
//
// The three constructors make a dynptr over the packet of the context of the
// run: a [ctx.SKB] for the skb ones and a [ctx.XDP] for xdp, anything else
// fails the run with an error wrapping [bpf.ErrInvalidProgram], as the kernel
// would not have loaded the program. Non-zero flags return -EINVAL and leave
// ptr an invalid (NULL) dynptr. The size is the packet length at that moment
// (that of skb->len or of the xdp buffer); the dynptr reads and writes the
// packet as it is when they run, so a packet that bpf_xdp_adjust_head or
// bpf_skb_pull_data changed shows through, and a range beyond a packet that has
// become shorter fails with -EFAULT. A socket buffer dynptr is read-only for
// the program types that cannot write packet data (the kernel picks
// bpf_dynptr_from_skb_rdonly for them); the dynptr of an XDP program never is.
// The skb metadata dynptr is always empty, as the model's socket buffers have no
// metadata area. The model's packets are all linear.
//
// bpf_dynptr_slice returns a pointer to len bytes at off of the dynptr when
// they are contiguous, which they always are here, or NULL for an invalid
// dynptr and for a range outside it; the kernel copies a range that is not
// contiguous into buf and returns buf. With a NULL buf and non-contiguous
// data it returns NULL. bpf_dynptr_slice_rdwr is the same for a dynptr the
// program may write: it returns NULL for a read-only one. A slice of a dynptr
// that is not over the packet needs no buffer either.
//
// bpf_dynptr_adjust(ptr, start, end) narrows the dynptr to the bytes from
// start to end of what it covers now. It returns -EINVAL for an invalid
// dynptr or start above end, and -ERANGE when start or end is beyond the
// size; the dynptr is unchanged in both cases. Offsets and sizes are 32-bit
// values. bpf_dynptr_is_null returns 1 for an invalid dynptr, bpf_dynptr_is_rdonly
// 1 for a read-only one (0 for an invalid one) and bpf_dynptr_size the number
// of bytes the dynptr covers, as a 32-bit value, or -EINVAL for an invalid
// dynptr. bpf_dynptr_clone copies the dynptr, with its type, offset, size and
// read-only flag, to clone; both name the same memory. An invalid dynptr makes
// the clone invalid and returns -EINVAL.
//
// bpf_dynptr_memset(ptr, off, size, val) sets size bytes at off to the low
// byte of val and bpf_dynptr_copy(dst, dst_off, src, src_off, size) copies
// size bytes between two dynptrs of any kind, in memmove fashion where they
// overlap. memset returns -EINVAL for a read-only dynptr, then -E2BIG for a
// range outside it. copy returns -EINVAL when a dynptr is invalid and size is
// not 0 (observed), then, since Linux 7.3, -E2BIG when size exceeds the length
// of either dynptr, then -EINVAL for a read-only destination and -E2BIG for a
// range outside a dynptr; before 7.3 the size comparison comes with the range
// checks, after the read-only one. The offsets and size are 64-bit values.
//
// bpf_probe_read_user_dynptr and the kernel, string variants read size bytes
// (or a string of at most size bytes with its NUL) at addr into the dynptr
// at off, from Env.User or Env.Kernel as the helpers of the same name do. The
// result is 0, or for the string kfuncs the length including the NUL; on a
// failure -EFAULT (-ERANGE for the kernel variants and an address in the user
// half), leaving the destination as it was. They return -E2BIG for a range
// outside the dynptr and -EINVAL for a read-only one.
//
// Unverified, left to the oracle (TestOracleDynptrKfuncs): the order of the
// checks of memset and the probe reads, the width of the result of bpf_dynptr_size and
// bpf_dynptr_is_null, that a failed probe read leaves the destination as it
// was, and the releases of the 6.18 kfuncs.
func init() {
	kfuncRegistrars = append(kfuncRegistrars, func(s *KfuncSet) {
		s.Register("bpf_dynptr_from_skb", func(c *Call) (uint64, error) { return kfuncDynptrFromCtx(c, dynptrTypeSkb) })
		s.Register("bpf_dynptr_from_xdp", func(c *Call) (uint64, error) { return kfuncDynptrFromCtx(c, dynptrTypeXdp) })
		s.Register("bpf_dynptr_from_skb_meta", func(c *Call) (uint64, error) { return kfuncDynptrFromCtx(c, dynptrTypeSkbMeta) })
		s.Register("bpf_dynptr_slice", func(c *Call) (uint64, error) { return kfuncDynptrSlice(c, false) })
		s.Register("bpf_dynptr_slice_rdwr", func(c *Call) (uint64, error) { return kfuncDynptrSlice(c, true) })
		s.Register("bpf_dynptr_adjust", kfuncDynptrAdjust)
		s.Register("bpf_dynptr_is_null", kfuncDynptrIsNull)
		s.Register("bpf_dynptr_is_rdonly", kfuncDynptrIsRdonly)
		s.Register("bpf_dynptr_size", kfuncDynptrSize)
		s.Register("bpf_dynptr_clone", kfuncDynptrClone)
		s.Register("bpf_dynptr_memset", kfuncDynptrMemset)
		s.Register("bpf_dynptr_copy", kfuncDynptrCopy)
		s.Register("bpf_probe_read_user_dynptr", func(c *Call) (uint64, error) { return kfuncProbeReadDynptr(c, probeUser, false) })
		s.Register("bpf_probe_read_kernel_dynptr", func(c *Call) (uint64, error) { return kfuncProbeReadDynptr(c, probeKernel, false) })
		s.Register("bpf_probe_read_user_str_dynptr", func(c *Call) (uint64, error) { return kfuncProbeReadDynptr(c, probeUser, true) })
		s.Register("bpf_probe_read_kernel_str_dynptr", func(c *Call) (uint64, error) { return kfuncProbeReadDynptr(c, probeKernel, true) })
	})
	ctxArgs := [5]ArgKind{ArgPtrToCtx, ArgAnything, ArgPtrToStack}
	probeArgs := [5]ArgKind{ArgPtrToStack, ArgAnything, ArgAnything, ArgAnything}
	// The slice kfuncs return a pointer to memory or NULL, which no RetKind
	// describes; they are marked KfuncRetNull and left to the verifier of
	// package verifier, which has its own rules for them.
	sliceArgs := [5]ArgKind{ArgPtrToStack, ArgAnything, ArgAnything, ArgAnything}
	addKfuncProtos(
		KfuncProto{Name: "bpf_dynptr_from_skb", Args: ctxArgs},
		KfuncProto{Name: "bpf_dynptr_from_xdp", Args: ctxArgs},
		KfuncProto{Name: "bpf_dynptr_from_skb_meta", Args: ctxArgs},
		KfuncProto{Name: "bpf_dynptr_slice", Args: sliceArgs, Flags: KfuncRetNull},
		KfuncProto{Name: "bpf_dynptr_slice_rdwr", Args: sliceArgs, Flags: KfuncRetNull},
		KfuncProto{Name: "bpf_dynptr_adjust", Args: [5]ArgKind{ArgPtrToStack, ArgAnything, ArgAnything}},
		KfuncProto{Name: "bpf_dynptr_is_null", Args: [5]ArgKind{ArgPtrToStack}},
		KfuncProto{Name: "bpf_dynptr_is_rdonly", Args: [5]ArgKind{ArgPtrToStack}},
		KfuncProto{Name: "bpf_dynptr_size", Args: [5]ArgKind{ArgPtrToStack}},
		KfuncProto{Name: "bpf_dynptr_clone", Args: [5]ArgKind{ArgPtrToStack, ArgPtrToStack}},
		KfuncProto{Name: "bpf_dynptr_memset", Args: [5]ArgKind{ArgPtrToStack, ArgAnything, ArgAnything, ArgAnything}},
		KfuncProto{Name: "bpf_dynptr_copy", Args: [5]ArgKind{ArgPtrToStack, ArgAnything, ArgPtrToStack, ArgAnything, ArgAnything}},
		KfuncProto{Name: "bpf_probe_read_user_dynptr", Args: probeArgs},
		KfuncProto{Name: "bpf_probe_read_kernel_dynptr", Args: probeArgs},
		KfuncProto{Name: "bpf_probe_read_user_str_dynptr", Args: probeArgs},
		KfuncProto{Name: "bpf_probe_read_kernel_str_dynptr", Args: probeArgs},
	)
}

// ctxDynptr makes the dynptr that bpf_dynptr_from_skb, _xdp and _skb_meta
// store for the context of the run, and reports whether the context is of the
// kind that typ names.
func ctxDynptr(c *Call, typ uint32) (dynptr, bool) {
	d := dynptr{data: uint64(regionCtx) << 32, typ: typ}
	switch x := c.Context().(type) {
	case *ctx.SKB:
		if typ == dynptrTypeXdp {
			return d, false
		}
		_, writable := x.Packet()
		if typ == dynptrTypeSkb {
			d.size, d.ro = uint32(min(len(x.Data()), dynptrMaxSize)), !writable
		}
		return d, true
	case *ctx.XDP:
		if typ != dynptrTypeXdp {
			return d, false
		}
		d.size = uint32(min(len(x.Data()), dynptrMaxSize))
		return d, true
	}
	return d, false
}

func kfuncDynptrFromCtx(c *Call, typ uint32) (uint64, error) {
	flags, ptr := c.R2, c.R3
	if _, err := c.WritableBytes(ptr, dynptrSize); err != nil {
		return 0, err
	}
	d, ok := ctxDynptr(c, typ)
	if !ok {
		return 0, fmt.Errorf("%w: a dynptr over the packet needs a matching packet context", bpf.ErrInvalidProgram)
	}
	if flags != 0 {
		return negErrno(eINVAL), storeDynptr(c, ptr, dynptr{})
	}
	return 0, storeDynptr(c, ptr, d)
}

// fits reports whether the 64-bit offset and n lie within the dynptr.
func (d dynptr) fits(offset, n uint64) bool {
	l := d.length()
	return n <= l && offset <= l-n
}

func kfuncDynptrSlice(c *Call, rdwr bool) (uint64, error) {
	d, err := loadDynptr(c, c.R1)
	if err != nil {
		return 0, err
	}
	offset, n := uint32(c.R2), uint32(c.R4)
	if !d.valid() || (rdwr && d.ro) || !d.inRange(offset, n) {
		return 0, nil
	}
	_, addr, errno, err := dynptrSpan(c, d, offset, n, false)
	if err != nil {
		return 0, err
	}
	if errno != 0 {
		return 0, nil
	}
	return addr, nil
}

func kfuncDynptrAdjust(c *Call) (uint64, error) {
	d, err := loadDynptr(c, c.R1)
	if err != nil {
		return 0, err
	}
	start, end := uint32(c.R2), uint32(c.R3)
	switch {
	case !d.valid() || start > end:
		return negErrno(eINVAL), nil
	case start > d.size || end > d.size:
		return negErrno(eRANGE), nil
	}
	d.offset += start
	d.size = end - start
	return 0, storeDynptr(c, c.R1, d)
}

func kfuncDynptrIsNull(c *Call) (uint64, error) {
	d, err := loadDynptr(c, c.R1)
	if err != nil {
		return 0, err
	}
	return b2u(!d.valid()), nil
}

func kfuncDynptrIsRdonly(c *Call) (uint64, error) {
	d, err := loadDynptr(c, c.R1)
	if err != nil {
		return 0, err
	}
	return b2u(d.valid() && d.ro), nil
}

func kfuncDynptrSize(c *Call) (uint64, error) {
	d, err := loadDynptr(c, c.R1)
	if err != nil {
		return 0, err
	}
	if !d.valid() {
		return uint64(uint32(negErrno(eINVAL))), nil
	}
	return uint64(d.size), nil
}

func b2u(b bool) uint64 {
	if b {
		return 1
	}
	return 0
}

func kfuncDynptrClone(c *Call) (uint64, error) {
	d, err := loadDynptr(c, c.R1)
	if err != nil {
		return 0, err
	}
	if _, err := c.WritableBytes(c.R2, dynptrSize); err != nil {
		return 0, err
	}
	if !d.valid() {
		return negErrno(eINVAL), storeDynptr(c, c.R2, dynptr{})
	}
	return 0, storeDynptr(c, c.R2, d)
}

func kfuncDynptrMemset(c *Call) (uint64, error) {
	d, err := loadDynptr(c, c.R1)
	if err != nil {
		return 0, err
	}
	offset, size, val := c.R2, c.R3, byte(c.R4)
	switch {
	case d.ro:
		return negErrno(eINVAL), nil
	case !d.fits(offset, size):
		return negErrno(e2BIG), nil
	case size == 0:
		return 0, nil
	}
	to, _, errno, err := dynptrSpan(c, d, uint32(offset), uint32(size), true)
	if err != nil {
		return 0, err
	}
	if errno != 0 {
		return negErrno(errno), nil
	}
	for i := range to {
		to[i] = val
	}
	return 0, nil
}

// dynptrCopySizeFirst is the first release (observed on 7.3; 7.2 and older
// differ) whose bpf_dynptr_copy compares size with the length of each dynptr
// before it looks at the read-only flag and the offsets.
var dynptrCopySizeFirst = bpf.KernelVersion{Major: 7, Minor: 3}

// dynptrCopySizeFirstStable is the older series that took over the order of
// dynptrCopySizeFirst in a stable release: 6.18.70 has it, 6.18.67 does not.
// A target version names no patch release, so it stands for the newest one.
var dynptrCopySizeFirstStable = bpf.KernelVersion{Major: 6, Minor: 18}

func kfuncDynptrCopy(c *Call) (uint64, error) {
	dst, err := loadDynptr(c, c.R1)
	if err != nil {
		return 0, err
	}
	src, err := loadDynptr(c, c.R3)
	if err != nil {
		return 0, err
	}
	dstOff, srcOff, size := c.R2, c.R4, c.R5
	kver := c.m.vm.kver
	switch {
	case (!dst.valid() || !src.valid()) && size != 0:
		return negErrno(eINVAL), nil
	case (kver.AtLeast(dynptrCopySizeFirst) || kver == dynptrCopySizeFirstStable) && (size > dst.length() || size > src.length()):
		return negErrno(e2BIG), nil
	case dst.ro:
		return negErrno(eINVAL), nil
	case !dst.fits(dstOff, size) || !src.fits(srcOff, size):
		return negErrno(e2BIG), nil
	case size == 0:
		return 0, nil
	}
	from, _, errno, err := dynptrSpan(c, src, uint32(srcOff), uint32(size), false)
	if err != nil {
		return 0, err
	}
	if errno != 0 {
		return negErrno(errno), nil
	}
	to, _, errno, err := dynptrSpan(c, dst, uint32(dstOff), uint32(size), true)
	if err != nil {
		return 0, err
	}
	if errno != 0 {
		return negErrno(errno), nil
	}
	copy(to, from)
	return 0, nil
}

func kfuncProbeReadDynptr(c *Call, src probeSrc, str bool) (uint64, error) {
	d, err := loadDynptr(c, c.R1)
	if err != nil {
		return 0, err
	}
	offset, size, addr := c.R2, c.R3, c.R4
	switch {
	case !d.fits(offset, size):
		return negErrno(e2BIG), nil
	case size == 0:
		return 0, nil
	case d.ro:
		return negErrno(eINVAL), nil
	}
	to, _, errno, err := dynptrSpan(c, d, uint32(offset), uint32(size), true)
	if err != nil {
		return 0, err
	}
	if errno != 0 {
		return negErrno(errno), nil
	}
	// Read into a copy, so that a failure leaves the destination alone.
	tmp := slices.Clone(to)
	if str {
		n, ok := probeFetchStr(c, tmp, addr, src)
		if !ok {
			return negErrno(c.probeFault(src, addr)), nil
		}
		copy(to, tmp)
		return uint64(n), nil
	}
	if !probeFetch(c, tmp, addr, src) {
		return negErrno(c.probeFault(src, addr)), nil
	}
	copy(to, tmp)
	return 0, nil
}
