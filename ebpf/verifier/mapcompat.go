package verifier

import (
	"fmt"
	"slices"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// sleepableMaps are the map types that a sleepable program may use: the ones
// whose lookups never wait on a lock that a sleeping program could hold.
var sleepableMaps = []maps.Type{
	maps.TypeArray, maps.TypeHash, maps.TypeLRUHash, maps.TypePerCPUArray, maps.TypePerCPUHash,
	maps.TypeLRUPerCPUHash, maps.TypeArrayOfMaps, maps.TypeHashOfMaps, maps.TypeRingBuf,
	maps.TypeUserRingBuf, maps.TypeInodeStorage, maps.TypeSkStorage, maps.TypeTaskStorage,
	maps.TypeCgrpStorage, maps.TypeArena,
}

// sleepable reports whether the program may sleep: it asked for it, or its
// type always does.
func (p *Program) sleepable() bool {
	return p.Flags&FlagSleepable != 0 || p.Type == progs.TypeSyscall
}

// checkMapCompat is the check of every map that a pseudo LD_IMM64 names
// against the program, which the kernel makes for all instructions before
// the walk.
func checkMapCompat(p *Program, c *config) error {
	if err := checkValueLoads(p, c); err != nil {
		return err
	}
	if err := checkLockMaps(p); err != nil {
		return err
	}
	if err := checkTimerMaps(p, c); err != nil {
		return err
	}
	if !p.sleepable() {
		return nil
	}
	if err := checkSleepableType(p, c); err != nil {
		return err
	}
	v := c.features.Kernel()
	progArray := v.IsZero() || v.AtLeast(sleepableProgArraySince)
	slot := 0
	for i := range p.Instructions {
		in := &p.Instructions[i]
		if in.Op == ebpf.OpLdImm64 {
			switch in.Src {
			case ebpf.PseudoMapFD, ebpf.PseudoMapIdx, ebpf.PseudoMapValue, ebpf.PseudoMapIdxValue:
				if m := int(in.Imm); m >= 0 && m < len(p.Maps) && p.Maps[m].Type == maps.TypeTaskStorage && !c.since(6, 1) {
					if c.since(5, 16) {
						return notImpl("task storage in a sleepable program before Linux 6.1")
					}
					return &Error{Insn: slot, Kind: KindOther,
						Msg: "Sleepable programs can only use array, hash, and ringbuf maps"}
				}
				if m := int(in.Imm); m >= 0 && m < len(p.Maps) && !slices.Contains(sleepableMaps, p.Maps[m].Type) &&
					(!progArray || p.Maps[m].Type != maps.TypeProgArray) {
					return &Error{Insn: slot, Kind: KindOther,
						Msg: "Sleepable programs can only use array, hash, ringbuf and local storage maps"}
				}
			}
		}
		slot += in.Slots()
	}
	return nil
}

// checkSleepableType checks that a program of the type may ask to sleep.
// The tracing and LSM types have their rules in resolveTarget.
func checkSleepableType(p *Program, c *config) error {
	since := bpf.KernelVersion{}
	switch p.Type {
	case progs.TypeSyscall, progs.TypeTracing, progs.TypeLSM, progs.TypeStructOps:
		return nil
	case progs.TypeExt:
		return notImpl("sleepable %v programs", p.Type)
	case progs.TypeKprobe:
		// The releases between the last that refused one and the first
		// that took one were not run.
		if c.since(5, 16) && !c.since(6, 1) {
			return notImpl("sleepable %v programs before Linux 6.1", p.Type)
		}
		since = bpf.KernelVersion{Major: 6, Minor: 1}
	case progs.TypeTracepoint, progs.TypeRawTracepoint:
		since = bpf.KernelVersion{Major: 7, Minor: 1}
	}
	if !since.IsZero() && c.since(since.Major, since.Minor) {
		return nil
	}
	return &Error{Kind: KindOther, Msg: "Program of this type cannot be sleepable"}
}

// checkValueLoads checks every load of the address of a map value or of a
// function. The kernel does that before the walk, so it also refuses a load that
// is never reached.
func checkValueLoads(p *Program, c *config) error {
	slot := 0
	for i := range p.Instructions {
		in := &p.Instructions[i]
		if isFuncLoad(in) && !c.since(5, 13) {
			return &Error{Insn: slot, Kind: KindUnsupported,
				Msg: "unrecognized bpf_ld_imm64 insn: the address of a function needs Linux 5.13"}
		}
		if in.Op == ebpf.OpLdImm64 && (in.Src == ebpf.PseudoMapValue || in.Src == ebpf.PseudoMapIdxValue) {
			if !c.since(5, 2) {
				return &Error{Insn: slot, Kind: KindUnsupported,
					Msg: "unrecognized bpf_ld_imm64 insn: a map value load needs Linux 5.2"}
			}
			if n := int(in.Imm); n >= 0 && n < len(p.Maps) {
				if err := checkValueLoad(&p.Maps[n], int64(int32(in.Imm64>>32))); err != nil {
					err.Insn = slot
					return err
				}
			}
		}
		slot += in.Slots()
	}
	return nil
}

// checkValueLoad checks the address of the value of m at off.
func checkValueLoad(m *MapSpec, off int64) *Error {
	switch m.Type {
	case maps.TypeInsnArray, maps.TypeArena:
		// The walk judges these.
		return nil
	case maps.TypeArray:
		if off < 0 || off >= int64(m.ValueSize) || m.MaxEntries != 1 {
			return &Error{Kind: KindMemAccess,
				Msg: fmt.Sprintf("invalid access to map value pointer, value_size=%d off=%d", m.ValueSize, off)}
		}
		return nil
	}
	return &Error{Kind: KindOther, Msg: "no direct value access support for this map type"}
}

// Kernel releases that changed what sleepable programs may do with maps and
// what a ring buffer reservation may be used for.
var (
	sleepableProgArraySince = bpf.KernelVersion{Major: 7, Minor: 0}
	allocMemOffsetSince     = bpf.KernelVersion{Major: 5, Minor: 15}
)

// allocMemOffsetChecked reports whether the target kernel refuses to use or
// release a ring buffer reservation through a pointer that moved.
func (c *config) allocMemOffsetChecked() bool {
	v := c.features.Kernel()
	return v.IsZero() || v.AtLeast(allocMemOffsetSince)
}

// Kernel releases that changed which program types may use the socket maps.
var (
	sockMapLookupSince = bpf.KernelVersion{Major: 5, Minor: 10}
	sockMapMutateSince = bpf.KernelVersion{Major: 5, Minor: 10}

	// sockMapMutateUntil is the release where socket filters, tc, XDP and
	// flow dissector programs lost the right to change the socket maps.
	sockMapMutateUntil = bpf.KernelVersion{Major: 7, Minor: 3}
)

// mapHelperAllowed refines [mapAllowed] with the program type and the
// kernel: the socket maps may be read by a program only from 5.10 on, and
// from then on changed by a few program types alone. The maps of devices and
// of AF_XDP sockets may be read from 5.4 on.
func (c *config) mapHelperAllowed(t progs.Type, helper string, mt maps.Type) bool {
	if helper == "map_lookup_elem" && (mt == maps.TypeDevMap || mt == maps.TypeXSKMap) {
		return c.since(5, 4)
	}
	if mt != maps.TypeSockMap && mt != maps.TypeSockHash {
		return true
	}
	v := c.features.Kernel()
	atLeast := func(k bpf.KernelVersion) bool { return v.IsZero() || v.AtLeast(k) }
	switch helper {
	case "map_lookup_elem":
		return atLeast(sockMapLookupSince)
	case "map_update_elem", "map_delete_elem":
		if !atLeast(sockMapMutateSince) {
			return true
		}
		switch t {
		case progs.TypeSockOps, progs.TypeSKReuseport, progs.TypeSKLookup:
			return true
		case progs.TypeSKSKB, progs.TypeSKMsg:
			// socketMapUse leaves these unjudged.
			return true
		case progs.TypeSocketFilter, progs.TypeSchedCLS, progs.TypeSchedACT, progs.TypeXDP, progs.TypeFlowDissector:
			return !atLeast(sockMapMutateUntil)
		}
		return false
	}
	return true
}
