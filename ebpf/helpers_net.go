package ebpf

import (
	"fmt"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
)

// Helper IDs of the packet helpers, matching enum bpf_func_id.
const (
	// HelperSkbStoreBytes is bpf_skb_store_bytes(skb, offset, from, len,
	// flags).
	HelperSkbStoreBytes int32 = 9

	// HelperSkbLoadBytes is bpf_skb_load_bytes(skb, offset, to, len).
	HelperSkbLoadBytes int32 = 26

	// HelperCsumDiff is bpf_csum_diff(from, from_size, to, to_size, seed).
	HelperCsumDiff int32 = 28

	// HelperXDPAdjustHead is bpf_xdp_adjust_head(xdp_md, delta).
	HelperXDPAdjustHead int32 = 44

	// HelperXDPAdjustMeta is bpf_xdp_adjust_meta(xdp_md, delta).
	HelperXDPAdjustMeta int32 = 54

	// HelperXDPAdjustTail is bpf_xdp_adjust_tail(xdp_md, delta).
	HelperXDPAdjustTail int32 = 65
)

// Flags of bpf_skb_store_bytes.
const (
	skbRecomputeCsum  = 1
	skbInvalidateHash = 2

	// csumDiffMax is the size of the kernel's scratch buffer for
	// bpf_csum_diff: from_size plus to_size cannot exceed it.
	csumDiffMax = 512 * 4

	intMax = 1<<31 - 1
)

func init() {
	registrars = append(registrars, registerNetHelpers)
	addProtos(
		HelperProto{ID: HelperSkbStoreBytes, Name: "skb_store_bytes", Args: [5]ArgKind{ArgPtrToCtx, ArgAnything, ArgPtrToMem, ArgConstSize, ArgAnything}},
		HelperProto{ID: HelperSkbLoadBytes, Name: "skb_load_bytes", Args: [5]ArgKind{ArgPtrToCtx, ArgAnything, ArgPtrToUninitMem, ArgConstSize}},
		HelperProto{ID: HelperCsumDiff, Name: "csum_diff", Args: [5]ArgKind{ArgPtrToMemOrNull, ArgConstSizeOrZero, ArgPtrToMemOrNull, ArgConstSizeOrZero, ArgAnything}},
		HelperProto{ID: HelperXDPAdjustHead, Name: "xdp_adjust_head", Args: [5]ArgKind{ArgPtrToCtx, ArgAnything}},
		HelperProto{ID: HelperXDPAdjustMeta, Name: "xdp_adjust_meta", Args: [5]ArgKind{ArgPtrToCtx, ArgAnything}},
		HelperProto{ID: HelperXDPAdjustTail, Name: "xdp_adjust_tail", Args: [5]ArgKind{ArgPtrToCtx, ArgAnything}},
	)
}

// registerNetHelpers adds the packet helpers to a default set. They work on
// the typed contexts of [VM.RunContext]: the XDP helpers on a [ctx.XDP], the skb
// helpers on a [ctx.SKB]. Called from a run with another kind of context
// (or with [VM.Run]), they fail the run with [bpf.ErrInvalidProgram], where
// the kernel's verifier would have refused the program.
//
//	 9 bpf_skb_store_bytes  0 or -errno; tc programs only
//	26 bpf_skb_load_bytes   0 or -errno; the destination is zeroed on error
//	28 bpf_csum_diff        32-bit checksum, or -EINVAL
//	44 bpf_xdp_adjust_head  0 or -EINVAL
//	54 bpf_xdp_adjust_meta  0, -EINVAL, -EACCES or -ENOTSUPP (524)
//	65 bpf_xdp_adjust_tail  0 or -EINVAL
//
// bpf_skb_load_bytes reads from the start of the skb's data, which is the
// Ethernet header for tc programs and the network header for socket filters
// and cgroup skb programs; it returns -EFAULT, with the destination zeroed,
// when offset (as an unsigned 32-bit number above INT_MAX, or not) plus len
// passes the end of the packet. bpf_skb_store_bytes returns -EINVAL for a
// flag other than BPF_F_RECOMPUTE_CSUM and BPF_F_INVALIDATE_HASH, and
// -EFAULT for an offset above INT_MAX or a range past the end of the
// packet; BPF_F_INVALIDATE_HASH clears the skb's hash and the checksum flag
// has no effect, as the model has no checksum state.
//
// bpf_csum_diff adds the 32-bit words of to and of ~from (from inverted) to
// seed, with end-around carry; the sum of the words is 32 bits wide. Both
// sizes must be multiples of 4 and their sum at most 2048, else -EINVAL.
// This is what Linux 6.12 and earlier return on x86-64 (the architecture's
// csum_partial decides, and other architectures may fold differently). From
// 6.18 the result is folded to 16 bits and other sizes are accepted. The
// release of the context ([ctx.Versioned]) picks the behaviour.
//
// bpf_xdp_adjust_head, _meta and _tail follow net/core/filter.c as described
// by [ctx.XDP.AdjustHead], [ctx.XDP.AdjustMeta] and [ctx.XDP.AdjustTail].
// Packet pointers that the program loaded before the call are stale, as the
// verifier makes them in the kernel: reloading data, data_end and data_meta
// from the context gives the new ones.
func registerNetHelpers(h *HelperSet, _ *helperConfig) {
	h.Register(HelperSkbStoreBytes, helperSkbStoreBytes)
	h.Register(HelperSkbLoadBytes, helperSkbLoadBytes)
	h.Register(HelperCsumDiff, helperCsumDiff)
	h.Register(HelperXDPAdjustHead, func(c *Call) (uint64, error) { return helperXDPAdjust(c, "xdp_adjust_head", (*ctx.XDP).AdjustHead) })
	h.Register(HelperXDPAdjustMeta, func(c *Call) (uint64, error) { return helperXDPAdjust(c, "xdp_adjust_meta", (*ctx.XDP).AdjustMeta) })
	h.Register(HelperXDPAdjustTail, func(c *Call) (uint64, error) { return helperXDPAdjust(c, "xdp_adjust_tail", (*ctx.XDP).AdjustTail) })
}

func helperXDPAdjust(c *Call, name string, adjust func(*ctx.XDP, int32) int) (uint64, error) {
	x, ok := c.Context().(*ctx.XDP)
	if !ok {
		return 0, fmt.Errorf("%w: bpf_%s needs an XDP context", bpf.ErrInvalidProgram, name)
	}
	// The delta is a C int: the low 32 bits of the register.
	return negErrno(adjust(x, int32(c.R2))), nil
}

func helperSkbLoadBytes(c *Call) (uint64, error) {
	s, ok := c.Context().(*ctx.SKB)
	if !ok {
		return 0, fmt.Errorf("%w: bpf_skb_load_bytes needs a socket buffer context", bpf.ErrInvalidProgram)
	}
	n := uint64(uint32(c.R4))
	to, err := c.WritableBytes(c.R3, n)
	if err != nil {
		return 0, err
	}
	off := uint64(uint32(c.R2))
	data := s.Data()
	if off > intMax || off+n > uint64(len(data)) {
		clear(to)
		return negErrno(eFAULT), nil
	}
	copy(to, data[off:off+n])
	return 0, nil
}

func helperSkbStoreBytes(c *Call) (uint64, error) {
	s, ok := c.Context().(*ctx.SKB)
	if !ok {
		return 0, fmt.Errorf("%w: bpf_skb_store_bytes needs a socket buffer context", bpf.ErrInvalidProgram)
	}
	if _, writable := s.Packet(); !writable {
		return 0, fmt.Errorf("%w: bpf_skb_store_bytes is not available to this program type", bpf.ErrInvalidProgram)
	}
	n := uint64(uint32(c.R4))
	from, err := c.Bytes(c.R3, n)
	if err != nil {
		return 0, err
	}
	flags := c.R5
	if flags&^(skbRecomputeCsum|skbInvalidateHash) != 0 {
		return negErrno(eINVAL), nil
	}
	off := uint64(uint32(c.R2))
	data := s.Data()
	if off > intMax || off+n > uint64(len(data)) {
		return negErrno(eFAULT), nil
	}
	copy(data[off:], from)
	if flags&skbInvalidateHash != 0 {
		s.Hash = 0
	}
	return 0, nil
}

// kernelOf returns the kernel release that the run's context models, zero
// (the newest) for contexts that do not say.
func kernelOf(c *Call) bpf.KernelVersion {
	if v, ok := c.Context().(ctx.Versioned); ok {
		return v.KernelVersion()
	}
	return bpf.KernelVersion{}
}

// csumFolds is the first release whose bpf_csum_diff returns the sum folded
// to 16 bits and accepts sizes that are not a multiple of 4. Releases before
// it return the 32-bit end-around sum of the 32-bit words (what x86-64's
// csum_partial gives) and refuse such sizes. The oracle saw the change
// between 6.12 and 6.18; the results for the odd sizes of 6.18 and later are
// a guess (the bytes past the last whole word count as a zero-padded word,
// the from bytes inverted) that the next oracle run decides.
var csumFolds = bpf.KernelVersion{Major: 6, Minor: 18}

func helperCsumDiff(c *Call) (uint64, error) {
	k := kernelOf(c)
	folds := k.IsZero() || k.Compare(csumFolds) >= 0
	fromSize, toSize := uint64(uint32(c.R2)), uint64(uint32(c.R4))
	if (!folds && (fromSize|toSize)&3 != 0) || fromSize+toSize > csumDiffMax {
		return negErrno(eINVAL), nil
	}
	from, err := c.Bytes(c.R1, fromSize)
	if err != nil {
		return 0, err
	}
	to, err := c.Bytes(c.R3, toSize)
	if err != nil {
		return 0, err
	}
	seed := uint32(c.R5)
	var sum uint32
	if folds {
		var s uint32
		add16 := func(b []byte, invert bool) {
			for i := 0; i < len(b); i += 2 {
				w := uint32(b[i])
				if i+1 < len(b) {
					w |= uint32(b[i+1]) << 8
				}
				if invert {
					w = ^w & 0xffff
					if i+1 == len(b) {
						w &= 0xff
					}
				}
				s += w
			}
		}
		add16(from, true)
		add16(to, false)
		for s>>16 != 0 {
			s = s&0xffff + s>>16
		}
		sum = s
	} else {
		// The 32-bit words, end-around carry. At most 512 of them: the
		// 64-bit accumulator cannot overflow.
		var s uint64
		for i := 0; i+3 < len(from); i += 4 {
			s += uint64(^le.Uint32(from[i:]))
		}
		for i := 0; i+3 < len(to); i += 4 {
			s += uint64(le.Uint32(to[i:]))
		}
		s = s&0xffffffff + s>>32
		s = s&0xffffffff + s>>32
		sum = uint32(s)
	}
	ret := seed + sum
	if ret < seed {
		ret++
	}
	if folds {
		for ret>>16 != 0 {
			ret = ret&0xffff + ret>>16
		}
	}
	return uint64(ret), nil
}
