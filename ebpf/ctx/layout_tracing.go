package ctx

import (
	"fmt"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// DefaultArch is the architecture whose struct pt_regs [Lookup] returns for
// kprobe and perf_event programs. It is [ArchX86_64]: the oracle runs that
// back the layouts ran on x86_64. Set it before the first Lookup to model
// another architecture; [RegsLayout] and [PerfEventLayout] take the
// architecture as an argument.
var DefaultArch = ArchX86_64

// Limits of the tracing contexts, as the oracle runs on the 13 kernels from
// 4.19 to 7.3 show them. None of them changed between those releases.
const (
	// traceMaxSize is the end of the tracepoint context: the verifier
	// accepts loads below offset 8192 (PERF_MAX_TRACE_SIZE) whatever the
	// size of the tracepoint's record, even on 4.19.
	traceMaxSize = 8192

	// traceCommonSize is the size of the common header in front of a
	// record (common_type, common_flags, common_preempt_count and
	// common_pid): a tracepoint program may not touch it.
	traceCommonSize = 8

	// rawTPMaxArgs is the number of u64 arguments of a raw tracepoint
	// program (MAX_BPF_FUNC_ARGS).
	rawTPMaxArgs = 12
)

// Releases whose kprobe contexts differ from their predecessors, from the
// oracle runs. The kernels between the two tested ones (6.12 and 6.18) are
// not known.
var (
	kprobeWriteV618 = bpf.KernelVersion{Major: 6, Minor: 18}
	kprobeWriteV619 = bpf.KernelVersion{Major: 6, Minor: 19}
	kprobeWriteV73  = bpf.KernelVersion{Major: 7, Minor: 3}
)

var (
	tracepointLayout = &Layout{
		Type: progs.TypeTracepoint, Struct: "trace_entry", Size: traceMaxSize, Direct: true, Floor: traceCommonSize,
	}

	rawTracepointLayout         = rawTPLayout(progs.TypeRawTracepoint, false)
	rawTracepointWritableLayout = rawTPLayout(progs.TypeRawTracepointWritable, true)

	// The widest trampoline contexts: 12 argument slots, with a return
	// value slot after them for fexit, fmod_ret and lsm.
	fentryLayout = tracingLayout(maxTracingArgs, false, nil, false)
	fexitLayout  = tracingLayout(maxTracingArgs, true, nil, false)

	// Layouts per architecture, built once so that Lookup can share them.
	kprobeLayouts    = map[Arch]*Layout{}
	perfEventLayouts = map[Arch]*Layout{}
)

func init() {
	for _, a := range []Arch{ArchX86_64, ArchARM64} {
		kprobeLayouts[a] = RegsLayout(a)
		perfEventLayouts[a] = PerfEventLayout(a)
	}
	lookups = append(lookups, lookupTracing)
}

// rawTPLayout builds the layout of a raw tracepoint program: the arguments
// as an array of u64. The verifier accepts a load of any aligned size inside
// the 96 bytes, stores never. The writable flavour hands the program a
// pointer to its buffer in args[0], and refuses a load that starts at
// offset 0 and is not 8 bytes wide.
func rawTPLayout(t progs.Type, writable bool) *Layout {
	l := &Layout{Type: t, Struct: "bpf_raw_tracepoint_args", Size: rawTPMaxArgs * 8, Direct: true}
	for i := range rawTPMaxArgs {
		f := Field{Name: fmt.Sprintf("args[%d]", i), Off: uint32(i) * 8, Size: 8, Kind: KindScalar, Read: true}
		if writable && i == 0 {
			f.Kind = KindBuffer
		}
		l.Fields = append(l.Fields, f)
	}
	return l
}

func lookupTracing(t progs.Type, at progs.AttachType) (*Layout, bool) {
	switch t {
	case progs.TypeKprobe:
		l := kprobeLayouts[DefaultArch]
		return l, l != nil
	case progs.TypePerfEvent:
		l := perfEventLayouts[DefaultArch]
		return l, l != nil
	case progs.TypeTracepoint:
		return tracepointLayout, true
	case progs.TypeRawTracepoint:
		return rawTracepointLayout, true
	case progs.TypeRawTracepointWritable:
		return rawTracepointWritableLayout, true
	case progs.TypeTracing:
		// AttachTraceIter has no fixed layout: see [NewIter].
		switch at {
		case progs.AttachTraceFentry:
			return fentryLayout, true
		case progs.AttachTraceFexit, progs.AttachModifyReturn:
			return fexitLayout, true
		}
	case progs.TypeLSM:
		if at == progs.AttachLSMMAC {
			return fexitLayout, true
		}
	}
	// Without an attach type the arguments of a tracing program follow the
	// BTF prototype of the traced function, not a fixed struct.
	return nil, false
}

// PerfEventLayout returns the layout of struct bpf_perf_event_data for a
// perf_event program on architecture a, or nil for an unknown one: the
// architecture's pt_regs, then sample_period and addr, both u64.
//
// The registers are read with 8-byte loads only. sample_period and addr take
// loads of 1, 2, 4 and 8 bytes at any aligned offset inside them (the
// kernel rewrites them into loads through the event). Stores are refused
// everywhere. The oracle runs of the x86_64 layout agree on all kernels
// from 4.19 to 7.3; the arm64 layout follows the same rules with
// user_pt_regs in front and is not checked against a kernel.
func PerfEventLayout(a Arch) *Layout {
	regs := RegsLayout(a)
	if regs == nil {
		return nil
	}
	// The regs member is the architecture's user-visible register set:
	// all of pt_regs on x86_64, user_pt_regs on arm64.
	end := regs.Size
	if a == ArchARM64 {
		end = 272
	}
	l := &Layout{Type: progs.TypePerfEvent, Struct: "bpf_perf_event_data"}
	for _, f := range regs.Fields {
		if f.Off+f.Size > end {
			break
		}
		f.Name = "regs." + f.Name
		f.Write, f.WriteSince, f.WriteUntil = false, bpf.KernelVersion{}, bpf.KernelVersion{}
		l.Fields = append(l.Fields, f)
	}
	const narrow = 1<<1 | 1<<2 | 1<<4
	l.Fields = append(l.Fields,
		Field{Name: "sample_period", Off: end, Size: 8, Kind: KindScalar, Read: true, Narrow: narrow},
		Field{Name: "addr", Off: end + 8, Size: 8, Kind: KindScalar, Read: true, Narrow: narrow},
	)
	l.Size = end + 16
	return l
}
