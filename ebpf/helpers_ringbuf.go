package ebpf

import (
	"errors"
	"fmt"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// Helper IDs of the ring buffer and perf event helpers, matching enum
// bpf_func_id in the Linux UAPI.
const (
	// HelperPerfEventOutput is bpf_perf_event_output(ctx, map, flags, data,
	// size).
	HelperPerfEventOutput int32 = 25

	// HelperRingbufOutput is bpf_ringbuf_output(ringbuf, data, size,
	// flags).
	HelperRingbufOutput int32 = 130

	// HelperRingbufReserve is bpf_ringbuf_reserve(ringbuf, size, flags).
	HelperRingbufReserve int32 = 131

	// HelperRingbufSubmit is bpf_ringbuf_submit(data, flags).
	HelperRingbufSubmit int32 = 132

	// HelperRingbufDiscard is bpf_ringbuf_discard(data, flags).
	HelperRingbufDiscard int32 = 133

	// HelperRingbufQuery is bpf_ringbuf_query(ringbuf, flags).
	HelperRingbufQuery int32 = 134
)

// Further errno values returned by the helpers of this file (negated).
const (
	eAGAIN = 11
	eNOSPC = 28
)

// The ring buffer and perf event helpers are part of [DefaultHelpers]:
//
//	 25 bpf_perf_event_output  0 or -errno
//	130 bpf_ringbuf_output     0 or -errno
//	131 bpf_ringbuf_reserve    pointer to writable record memory, or 0
//	132 bpf_ringbuf_submit
//	133 bpf_ringbuf_discard
//	134 bpf_ringbuf_query      a position or size, 0 for an unknown flag
//
// They work on a [maps.RingBuf] and a [maps.PerfEventArray] that were given
// to [WithMaps]; the host reads what the program wrote with the readers of
// those maps. A map of another type is a program the kernel's verifier
// rejects, and fails the run with an error wrapping [bpf.ErrInvalidProgram].
//
// bpf_ringbuf_reserve(ringbuf, size, flags) returns NULL for non-zero flags,
// a record above 1<<30-1 bytes or larger than the ring, and a full ring. The
// record is mapped into the guest like a map value, so it counts towards the
// limit of 256 distinct regions in one run ([ErrRegionLimit]).
// bpf_ringbuf_submit and bpf_ringbuf_discard take the pointer that reserve
// returned, unchanged; any other pointer, or one that was already released,
// fails the run with an error wrapping [bpf.ErrInvalidProgram], as the
// verifier would not have loaded the program. Their flags are the wakeup
// flags; unknown bits are ignored. A program that exits without releasing a
// reservation leaves the record busy: the host reader then never gets it or
// any record after it. The kernel's verifier rejects such programs, and this
// interpreter does not.
//
// bpf_ringbuf_output(ringbuf, data, size, flags) copies data into a new
// record: it returns -EINVAL for flags other than the wakeup flags and -EAGAIN
// when there is no room. bpf_ringbuf_query(ringbuf, flag) returns the pending
// bytes, ring size, consumer position or producer position for flag 0 to 3.
//
// bpf_perf_event_output(ctx, map, flags, data, size) stores data in the perf
// buffer of slot flags&0xffffffff, or of the CPU of the run
// ([Call.CPU]) for BPF_F_CURRENT_CPU (0xffffffff). Other bits of flags return
// -EINVAL (the bits above 32 select how much packet data the kernel's
// networking variant appends, which is not modelled), a slot out of range
// -E2BIG, a slot without a buffer -ENOENT, a slot of another CPU -EOPNOTSUPP
// and a full buffer -ENOSPC. The ctx argument is not used.

func init() {
	registrars = append(registrars, func(h *HelperSet, _ *helperConfig) {
		h.Register(HelperPerfEventOutput, helperPerfEventOutput)
		h.Register(HelperRingbufOutput, helperRingbufOutput)
		h.Register(HelperRingbufReserve, helperRingbufReserve)
		h.Register(HelperRingbufSubmit, func(c *Call) (uint64, error) { return helperRingbufRelease(c, false) })
		h.Register(HelperRingbufDiscard, func(c *Call) (uint64, error) { return helperRingbufRelease(c, true) })
		h.Register(HelperRingbufQuery, helperRingbufQuery)
	})
	addProtos(
		HelperProto{ID: HelperPerfEventOutput, Name: "perf_event_output", GPLOnly: true,
			Args: [5]ArgKind{ArgPtrToCtx, ArgConstMapPtr, ArgAnything, ArgPtrToMem, ArgConstSizeOrZero}},
		HelperProto{ID: HelperRingbufOutput, Name: "ringbuf_output",
			Args: [5]ArgKind{ArgConstMapPtr, ArgPtrToMem, ArgConstSizeOrZero, ArgAnything}},
		HelperProto{ID: HelperRingbufReserve, Name: "ringbuf_reserve", Ret: RetPtrToAllocMemOrNull,
			Args: [5]ArgKind{ArgConstMapPtr, ArgConstAllocSizeOrZero, ArgAnything}},
		HelperProto{ID: HelperRingbufSubmit, Name: "ringbuf_submit", Ret: RetVoid, Releases: 1,
			Args: [5]ArgKind{ArgPtrToAllocMem, ArgAnything}},
		HelperProto{ID: HelperRingbufDiscard, Name: "ringbuf_discard", Ret: RetVoid, Releases: 1,
			Args: [5]ArgKind{ArgPtrToAllocMem, ArgAnything}},
		HelperProto{ID: HelperRingbufQuery, Name: "ringbuf_query",
			Args: [5]ArgKind{ArgConstMapPtr, ArgAnything}},
	)
}

// ringBufArg resolves r1 of the ring buffer helpers.
func ringBufArg(c *Call, handle uint64) (*maps.RingBuf, error) {
	mp, err := c.Map(handle)
	if err != nil {
		return nil, err
	}
	rb, ok := mp.(*maps.RingBuf)
	if !ok {
		return nil, fmt.Errorf("%w: %v map used as a ring buffer", bpf.ErrInvalidProgram, mp.Type())
	}
	return rb, nil
}

func helperRingbufOutput(c *Call) (uint64, error) {
	rb, err := ringBufArg(c, c.R1)
	if err != nil {
		return 0, err
	}
	data, err := c.Bytes(c.R2, c.R3)
	if err != nil {
		return 0, err
	}
	switch err := rb.Output(data, c.R4); {
	case err == nil:
		return 0, nil
	case errors.Is(err, maps.ErrNoSpace):
		return negErrno(eAGAIN), nil
	default:
		return negErrno(eINVAL), nil
	}
}

func helperRingbufReserve(c *Call) (uint64, error) {
	rb, err := ringBufArg(c, c.R1)
	if err != nil {
		return 0, err
	}
	if c.R2 > 1<<32-1 {
		return 0, nil
	}
	rec := rb.Reserve(uint32(c.R2), c.R3)
	if rec == nil {
		return 0, nil
	}
	ptr, err := c.MapValue(rec[:max(len(rec), 1)])
	if err != nil {
		// Give the record back before failing the run.
		_ = rb.Discard(rec, maps.RingBufNoWakeup)
		return 0, err
	}
	return ptr, nil
}

// helperRingbufRelease implements bpf_ringbuf_submit and bpf_ringbuf_discard.
// The pointer names the record: the ring buffer that owns it is one of the
// program's maps.
func helperRingbufRelease(c *Call, discard bool) (uint64, error) {
	b, err := c.Bytes(c.R1, 1)
	if err != nil {
		return 0, fmt.Errorf("%w: ring buffer record: %w", bpf.ErrInvalidProgram, err)
	}
	for _, mp := range c.m.vm.maps {
		rb, ok := mp.(*maps.RingBuf)
		if !ok {
			continue
		}
		if discard {
			err = rb.Discard(b, c.R2)
		} else {
			err = rb.Submit(b, c.R2)
		}
		if err == nil {
			return 0, nil
		}
	}
	return 0, fmt.Errorf("%w: %#x is not a live ring buffer reservation", bpf.ErrInvalidProgram, c.R1)
}

func helperRingbufQuery(c *Call) (uint64, error) {
	rb, err := ringBufArg(c, c.R1)
	if err != nil {
		return 0, err
	}
	return rb.Query(c.R2), nil
}

// currentCPUIndex is BPF_F_CURRENT_CPU, the index that stands for the CPU of
// the run.
const currentCPUIndex = 0xffffffff

func helperPerfEventOutput(c *Call) (uint64, error) {
	mp, err := c.Map(c.R2)
	if err != nil {
		return 0, err
	}
	pa, ok := mp.(*maps.PerfEventArray)
	if !ok {
		return 0, fmt.Errorf("%w: %v map used as a perf event array", bpf.ErrInvalidProgram, mp.Type())
	}
	data, err := c.Bytes(c.R4, c.R5)
	if err != nil {
		return 0, err
	}
	if c.R3>>32 != 0 {
		return negErrno(eINVAL), nil
	}
	cpu := c.CPU()
	index := uint32(c.R3)
	if index == currentCPUIndex {
		index = cpu
	}
	switch err := pa.Output(index, cpu, data); {
	case err == nil:
		return 0, nil
	case errors.Is(err, maps.ErrFull):
		return negErrno(e2BIG), nil
	case errors.Is(err, maps.ErrKeyNotExist):
		return negErrno(eNOENT), nil
	case errors.Is(err, maps.ErrWrongCPU):
		return negErrno(eNOTSUP), nil
	case errors.Is(err, maps.ErrNoSpace):
		return negErrno(eNOSPC), nil
	default:
		return negErrno(eINVAL), nil
	}
}
