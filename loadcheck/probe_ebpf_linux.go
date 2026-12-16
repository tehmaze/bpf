//go:build linux

package loadcheck

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/features"
	"github.com/tehmaze/bpf/internal/since"
)

// The probes of the eBPF part of [Probe]. Each runs its attempts, wraps what
// the kernel said in a probeRecord and lets the classifier decide.

// ret0Spec is the program every type probe loads: r0 = 0; exit.
func ret0Spec(t bpf.ProgType, attach bpf.AttachType, flags uint32) ProgramSpec {
	return ProgramSpec{Type: t, AttachType: uint32(attach), Flags: flags, Instructions: probeRet0()}
}

// progProbe is how a program type is loaded: the attach type and the flags
// that its early checks want.
type progProbe struct {
	typ    bpf.ProgType
	attach bpf.AttachType
	flags  uint32
}

// bpfFSleepable is BPF_F_SLEEPABLE, which programs of type syscall must set.
const bpfFSleepable = 16

// progProbes lists the program types, in the order of the enum.
var progProbes = []progProbe{
	{bpf.ProgSocketFilter, 0, 0},
	{bpf.ProgKprobe, 0, 0},
	{bpf.ProgSchedCLS, 0, 0},
	{bpf.ProgSchedACT, 0, 0},
	{bpf.ProgTracepoint, 0, 0},
	{bpf.ProgXDP, 0, 0},
	{bpf.ProgPerfEvent, 0, 0},
	{bpf.ProgCgroupSKB, 0, 0},
	{bpf.ProgCgroupSock, bpf.AttachCgroupInetSockCreate, 0},
	{bpf.ProgLWTIn, 0, 0},
	{bpf.ProgLWTOut, 0, 0},
	{bpf.ProgLWTXmit, 0, 0},
	{bpf.ProgSockOps, bpf.AttachCgroupSockOps, 0},
	{bpf.ProgSKSKB, bpf.AttachSKSKBStreamVerdict, 0},
	{bpf.ProgCgroupDevice, bpf.AttachCgroupDevice, 0},
	{bpf.ProgSKMsg, bpf.AttachSKMsgVerdict, 0},
	{bpf.ProgRawTracepoint, 0, 0},
	{bpf.ProgCgroupSockAddr, bpf.AttachCgroupInet4Bind, 0},
	{bpf.ProgLWTSeg6Local, 0, 0},
	{bpf.ProgLircMode2, bpf.AttachLircMode2, 0},
	{bpf.ProgSKReuseport, 0, 0},
	{bpf.ProgFlowDissector, bpf.AttachFlowDissector, 0},
	{bpf.ProgCgroupSysctl, bpf.AttachCgroupSysctl, 0},
	{bpf.ProgRawTracepointWritable, 0, 0},
	{bpf.ProgCgroupSockopt, bpf.AttachCgroupGetsockopt, 0},
	// The types below need an attach target in the kernel's BTF. They are
	// loaded without one: the verifier says so in its log, which is how the
	// classifier knows that the type got that far.
	{bpf.ProgTracing, bpf.AttachTraceFentry, 0},
	{bpf.ProgStructOps, 0, 0},
	{bpf.ProgExt, 0, 0},
	{bpf.ProgLSM, bpf.AttachLSMMAC, 0},
	{bpf.ProgSKLookup, bpf.AttachSKLookup, 0},
	{bpf.ProgSyscall, 0, bpfFSleepable},
	{bpf.ProgNetfilter, bpf.AttachNetfilter, 0},
}

// probeProgramTypes loads a minimal program of every type, with the control
// of a socket filter.
func (p *prober) probeProgramTypes() error {
	ctl, err := p.loadObs(ret0Spec(bpf.ProgSocketFilter, 0, 0))
	if err != nil {
		return err
	}
	for _, pp := range progProbes {
		probe, err := p.loadObs(ret0Spec(pp.typ, pp.attach, pp.flags))
		if err != nil {
			return err
		}
		v := p.finish(probeRecord{
			Key: progKey(pp.typ), Kind: kindProg,
			Obs: []namedObs{{"probe", probe}, {"control", ctl}},
		})
		p.b.SetProgramType(pp.typ, v.State)
	}
	// A type no kernel has.
	probe, err := p.loadObs(ret0Spec(9999, 0, 0))
	if err != nil {
		return err
	}
	p.canary(probeRecord{Key: "prog:9999", Kind: kindProg, Obs: []namedObs{{"probe", probe}, {"control", ctl}}})
	return nil
}

// canary classifies and reports a probe of an ID no kernel has, which the set
// does not keep.
func (p *prober) canary(rec probeRecord) {
	v := p.decide(rec)
	res := ProbeResult{Key: rec.Key, State: v.State, Detail: v.Why}
	if o, ok := rec.obs("probe"); ok {
		res.Errno = o.Errno
	}
	p.report.Results = append(p.report.Results, res)
}

// attachProbe describes how an attach type is probed.
type attachProbe struct {
	attach bpf.AttachType

	// typ is the program type that the attach type belongs to. When that
	// type is absent, so is the attach type.
	typ bpf.ProgType

	// sw means BPF_PROG_ATTACH decides: bpf_prog_attach has a case for the
	// attach type since the release that introduced it, so that EINVAL is
	// absence and EBADF presence. Without it only EBADF counts.
	sw bool

	// load means a program of typ is loaded with the attach type: kernels
	// check the expected attach type of that program type.
	load bool

	// control is the attach type of the control load, one that every kernel
	// with typ accepts.
	control bpf.AttachType
}

// attachProbes lists the attach types in the order of the enum. The ones with
// neither a switch nor a load nor an entry in attachLinks need an attach
// target; their answer is "Unknown" unless the program type is absent.
var attachProbes = []attachProbe{
	{bpf.AttachCgroupInetIngress, bpf.ProgCgroupSKB, true, false, 0},
	{bpf.AttachCgroupInetEgress, bpf.ProgCgroupSKB, true, false, 0},
	{bpf.AttachCgroupInetSockCreate, bpf.ProgCgroupSock, true, true, bpf.AttachCgroupInetSockCreate},
	{bpf.AttachCgroupSockOps, bpf.ProgSockOps, true, false, 0},
	{bpf.AttachSKSKBStreamParser, bpf.ProgSKSKB, true, false, 0},
	{bpf.AttachSKSKBStreamVerdict, bpf.ProgSKSKB, true, false, 0},
	{bpf.AttachCgroupDevice, bpf.ProgCgroupDevice, true, false, 0},
	{bpf.AttachSKMsgVerdict, bpf.ProgSKMsg, true, false, 0},
	{bpf.AttachCgroupInet4Bind, bpf.ProgCgroupSockAddr, true, true, bpf.AttachCgroupInet4Bind},
	{bpf.AttachCgroupInet6Bind, bpf.ProgCgroupSockAddr, true, true, bpf.AttachCgroupInet4Bind},
	{bpf.AttachCgroupInet4Connect, bpf.ProgCgroupSockAddr, true, true, bpf.AttachCgroupInet4Bind},
	{bpf.AttachCgroupInet6Connect, bpf.ProgCgroupSockAddr, true, true, bpf.AttachCgroupInet4Bind},
	{bpf.AttachCgroupInet4PostBind, bpf.ProgCgroupSock, true, true, bpf.AttachCgroupInetSockCreate},
	{bpf.AttachCgroupInet6PostBind, bpf.ProgCgroupSock, true, true, bpf.AttachCgroupInetSockCreate},
	{bpf.AttachCgroupUDP4Sendmsg, bpf.ProgCgroupSockAddr, true, true, bpf.AttachCgroupInet4Bind},
	{bpf.AttachCgroupUDP6Sendmsg, bpf.ProgCgroupSockAddr, true, true, bpf.AttachCgroupInet4Bind},
	{bpf.AttachLircMode2, bpf.ProgLircMode2, true, false, 0},
	{bpf.AttachFlowDissector, bpf.ProgFlowDissector, true, false, 0},
	{bpf.AttachCgroupSysctl, bpf.ProgCgroupSysctl, true, false, 0},
	{bpf.AttachCgroupUDP4Recvmsg, bpf.ProgCgroupSockAddr, true, true, bpf.AttachCgroupInet4Bind},
	{bpf.AttachCgroupUDP6Recvmsg, bpf.ProgCgroupSockAddr, true, true, bpf.AttachCgroupInet4Bind},
	{bpf.AttachCgroupGetsockopt, bpf.ProgCgroupSockopt, true, true, bpf.AttachCgroupGetsockopt},
	{bpf.AttachCgroupSetsockopt, bpf.ProgCgroupSockopt, true, true, bpf.AttachCgroupGetsockopt},
	{bpf.AttachTraceRawTP, bpf.ProgTracing, false, false, 0},
	{bpf.AttachTraceFentry, bpf.ProgTracing, false, false, 0},
	{bpf.AttachTraceFexit, bpf.ProgTracing, false, false, 0},
	{bpf.AttachModifyReturn, bpf.ProgTracing, false, false, 0},
	{bpf.AttachLSMMAC, bpf.ProgLSM, false, false, 0},
	{bpf.AttachTraceIter, bpf.ProgTracing, false, false, 0},
	{bpf.AttachCgroupInet4Getpeername, bpf.ProgCgroupSockAddr, true, true, bpf.AttachCgroupInet4Bind},
	{bpf.AttachCgroupInet6Getpeername, bpf.ProgCgroupSockAddr, true, true, bpf.AttachCgroupInet4Bind},
	{bpf.AttachCgroupInet4Getsockname, bpf.ProgCgroupSockAddr, true, true, bpf.AttachCgroupInet4Bind},
	{bpf.AttachCgroupInet6Getsockname, bpf.ProgCgroupSockAddr, true, true, bpf.AttachCgroupInet4Bind},
	{bpf.AttachXDPDevMap, bpf.ProgXDP, false, true, 0},
	{bpf.AttachCgroupInetSockRelease, bpf.ProgCgroupSock, true, true, bpf.AttachCgroupInetSockCreate},
	{bpf.AttachXDPCPUMap, bpf.ProgXDP, false, true, 0},
	{bpf.AttachSKLookup, bpf.ProgSKLookup, false, true, bpf.AttachSKLookup},
	{bpf.AttachXDP, bpf.ProgXDP, false, true, 0},
	{bpf.AttachSKSKBVerdict, bpf.ProgSKSKB, true, false, 0},
	{bpf.AttachSKReuseportSelect, bpf.ProgSKReuseport, false, true, 0},
	{bpf.AttachSKReuseportSelectOrMigrate, bpf.ProgSKReuseport, false, true, 0},
	{bpf.AttachPerfEvent, bpf.ProgPerfEvent, false, false, 0},
	{bpf.AttachTraceKprobeMulti, bpf.ProgKprobe, false, true, 0},
	{bpf.AttachLSMCgroup, bpf.ProgLSM, false, false, 0},
	{bpf.AttachStructOps, bpf.ProgStructOps, false, false, 0},
	{bpf.AttachNetfilter, bpf.ProgNetfilter, false, true, bpf.AttachNetfilter},
	{bpf.AttachTcxIngress, bpf.ProgSchedCLS, true, false, 0},
	{bpf.AttachTcxEgress, bpf.ProgSchedCLS, true, false, 0},
	{bpf.AttachTraceUprobeMulti, bpf.ProgKprobe, false, true, 0},
	{bpf.AttachCgroupUnixConnect, bpf.ProgCgroupSockAddr, true, true, bpf.AttachCgroupInet4Bind},
	{bpf.AttachCgroupUnixSendmsg, bpf.ProgCgroupSockAddr, true, true, bpf.AttachCgroupInet4Bind},
	{bpf.AttachCgroupUnixRecvmsg, bpf.ProgCgroupSockAddr, true, true, bpf.AttachCgroupInet4Bind},
	{bpf.AttachCgroupUnixGetpeername, bpf.ProgCgroupSockAddr, true, true, bpf.AttachCgroupInet4Bind},
	{bpf.AttachCgroupUnixGetsockname, bpf.ProgCgroupSockAddr, true, true, bpf.AttachCgroupInet4Bind},
	{bpf.AttachNetkitPrimary, bpf.ProgSchedCLS, true, false, 0},
	{bpf.AttachNetkitPeer, bpf.ProgSchedCLS, true, false, 0},
	{bpf.AttachTraceKprobeSession, bpf.ProgKprobe, false, true, 0},
	{bpf.AttachTraceUprobeSession, bpf.ProgKprobe, false, true, 0},
	{bpf.AttachTraceFsession, bpf.ProgTracing, false, false, 0},
	{bpf.AttachTraceFentryMulti, bpf.ProgTracing, false, false, 0},
	{bpf.AttachTraceFexitMulti, bpf.ProgTracing, false, false, 0},
	{bpf.AttachTraceFsessionMulti, bpf.ProgTracing, false, false, 0},
}

// bogusAttach is an expected attach type no kernel has.
const bogusAttach = 9999

// bpfAttachAttr is the BPF_PROG_ATTACH part of union bpf_attr.
type bpfAttachAttr struct {
	TargetFD    uint32
	AttachBPFFD uint32
	AttachType  uint32
	AttachFlags uint32
}

// bpfProgAttach calls BPF_PROG_ATTACH with descriptors that cannot be open:
// a kernel that knows the attach type gets as far as them and says EBADF.
func bpfProgAttach(a bpf.AttachType) probeObs {
	attr := bpfAttachAttr{TargetFD: ^uint32(0), AttachBPFFD: ^uint32(0), AttachType: uint32(a)}
	_, errno := bpfSyscall(unix.BPF_PROG_ATTACH, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	return probeObs{Loaded: errno == 0, Errno: errno}
}

// probeAttachTypes asks the kernel about every attach type: with
// BPF_PROG_ATTACH on invalid descriptors, by loading a program of the type
// that uses it with the attach type, with a bogus one and with a valid one,
// and for the types of attachLinks with BPF_LINK_CREATE or a map.
func (p *prober) probeAttachTypes() error {
	for _, ap := range attachProbes {
		rec := probeRecord{Key: tableKey("attach", since.AttachTypes, int64(ap.attach)), Kind: kindAttach, Params: map[string]string{}}
		if p.state[progKey(ap.typ)] == features.Absent {
			rec.Params["typeAbsent"] = "1"
		}
		if ap.sw {
			rec.Params["attach"] = "switch"
		}
		if rec.Params["typeAbsent"] != "1" {
			a, err := p.attempt(func() (probeObs, error) { return bpfProgAttach(ap.attach), nil })
			if err != nil {
				return err
			}
			rec.Obs = append(rec.Obs, namedObs{"attach", a})
			if ap.load {
				var obs [3]probeObs
				for i, at := range []bpf.AttachType{ap.attach, bogusAttach, ap.control} {
					flags := uint32(0)
					if ap.typ == bpf.ProgSyscall {
						flags = bpfFSleepable
					}
					if obs[i], err = p.loadObs(ret0Spec(ap.typ, at, flags)); err != nil {
						return err
					}
				}
				rec.Obs = append(rec.Obs, namedObs{"load", obs[0]}, namedObs{"bogus", obs[1]}, namedObs{"control", obs[2]})
			}
			more, err := p.attachLinkObs(ap.attach)
			if err != nil {
				return err
			}
			rec.Obs = append(rec.Obs, more...)
		}
		v := p.finish(rec)
		p.b.SetAttachType(ap.attach, v.State)
	}
	return nil
}

// probeMapAttr is union bpf_attr as BPF_MAP_CREATE uses it, up to the map
// token of Linux 6.9. Fields that a kernel does not know make it refuse the
// call with EINVAL while they are not zero.
type probeMapAttr struct {
	MapType           uint32
	KeySize           uint32
	ValueSize         uint32
	MaxEntries        uint32
	MapFlags          uint32
	InnerMapFD        uint32
	NumaNode          uint32
	MapName           [16]byte
	MapIfindex        uint32
	BTFFD             uint32
	BTFKeyTypeID      uint32
	BTFValueTypeID    uint32
	BTFVmlinuxValueID uint32
	MapExtra          uint64
	ValueTypeBTFObjFD int32
	MapTokenFD        int32
}

// badFD is a descriptor that is not open.
const badFD = ^uint32(0)

// mapObs creates one map and closes it again.
func (p *prober) mapObs(attr probeMapAttr) (probeObs, error) {
	return p.attempt(func() (probeObs, error) {
		raiseMemlock()
		fd, errno := bpfSyscall(unix.BPF_MAP_CREATE, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
		if errno == 0 {
			_ = unix.Close(fd)
			return probeObs{Loaded: true}, nil
		}
		if errno == syscall.EPERM || errno == syscall.ENOSYS {
			return probeObs{}, errnoUnavailable(errno)
		}
		return probeObs{Errno: errno}, nil
	})
}

// errnoUnavailable wraps the errno of a call that the kernel or the sandbox
// does not allow at all.
func errnoUnavailable(errno syscall.Errno) error {
	return &unavailableError{errno}
}

type unavailableError struct{ errno syscall.Errno }

func (e *unavailableError) Error() string {
	return ErrEBPFUnavailable.Error() + ": " + privilegeHint() + ": " + e.errno.Error()
}

func (e *unavailableError) Is(target error) bool { return target == ErrEBPFUnavailable }

func (e *unavailableError) Unwrap() error { return e.errno }

// mapRecipe is how a map type is created: the sizes that its allocation
// checks want, and what a good answer is (see classifyMap).
type mapRecipe struct {
	typ  maps.Type
	attr probeMapAttr
	mode string

	// alts are more attempts for a type whose allocation checks are not
	// documented: the type is present if any works.
	alts []probeMapAttr
}

// pageSize is the size of the ring buffers.
var pageSize = uint32(os.Getpagesize())

// storage is a map of local storage: the type needs a BTF key and value, and
// the probe gives it an invalid BTF descriptor.
func storage(t maps.Type) mapRecipe {
	return mapRecipe{typ: t, mode: "badfd", attr: probeMapAttr{
		MapType: uint32(t), KeySize: 4, ValueSize: 4, MapFlags: 1, // BPF_F_NO_PREALLOC
		BTFFD: badFD, BTFKeyTypeID: 1, BTFValueTypeID: 1,
	}}
}

// simple is a map of the given sizes.
func simple(t maps.Type, key, value, entries uint32) mapRecipe {
	return mapRecipe{typ: t, attr: probeMapAttr{MapType: uint32(t), KeySize: key, ValueSize: value, MaxEntries: entries}}
}

// mapRecipes lists the map types, in the order of the enum. The recipes are
// those of cilium/ebpf's feature probes, which in turn follow the kernel's
// allocation checks.
func mapRecipes() []mapRecipe {
	lpm := simple(maps.TypeLPMTrie, 8, 8, 1)
	lpm.attr.MapFlags = 1 // BPF_F_NO_PREALLOC
	ofMaps := func(t maps.Type) mapRecipe {
		r := simple(t, 4, 4, 1)
		r.attr.InnerMapFD, r.mode = badFD, "badfd"
		return r
	}
	cgroupStorage := func(t maps.Type) mapRecipe { return simple(t, 16, 4, 0) }
	structOps := simple(maps.TypeStructOps, 4, 4, 1)
	structOps.attr.BTFVmlinuxValueID, structOps.mode = 1, "structops"
	arena := simple(maps.TypeArena, 0, 0, 1)
	arena.attr.MapFlags = 0x400 // BPF_F_MMAPABLE
	// The resizable hash is new, and its checks are not in the sources this
	// was written from: try the sizes and flags that a hash takes.
	rhash := simple(maps.TypeRHash, 4, 4, 1)
	for _, k := range []uint32{4, 8} {
		for _, flags := range []uint32{0, 1} {
			a := simple(maps.TypeRHash, k, 8, 1).attr
			a.MapFlags = flags
			rhash.alts = append(rhash.alts, a)
		}
	}
	return []mapRecipe{
		simple(maps.TypeHash, 4, 4, 1),
		simple(maps.TypeArray, 4, 4, 1),
		simple(maps.TypeProgArray, 4, 4, 1),
		simple(maps.TypePerfEventArray, 4, 4, 1),
		simple(maps.TypePerCPUHash, 4, 4, 1),
		simple(maps.TypePerCPUArray, 4, 4, 1),
		simple(maps.TypeStackTrace, 4, 8, 1),
		simple(maps.TypeCgroupArray, 4, 4, 1),
		simple(maps.TypeLRUHash, 4, 4, 1),
		simple(maps.TypeLRUPerCPUHash, 4, 4, 1),
		lpm,
		ofMaps(maps.TypeArrayOfMaps),
		ofMaps(maps.TypeHashOfMaps),
		simple(maps.TypeDevMap, 4, 4, 1),
		simple(maps.TypeSockMap, 4, 4, 1),
		simple(maps.TypeCPUMap, 4, 4, 1),
		simple(maps.TypeXSKMap, 4, 4, 1),
		simple(maps.TypeSockHash, 4, 4, 1),
		cgroupStorage(maps.TypeCgroupStorage),
		simple(maps.TypeReusePortSockArray, 4, 4, 1),
		cgroupStorage(maps.TypePerCPUCgroupStorage),
		simple(maps.TypeQueue, 0, 4, 1),
		simple(maps.TypeStack, 0, 4, 1),
		storage(maps.TypeSkStorage),
		simple(maps.TypeDevMapHash, 4, 4, 1),
		structOps,
		simple(maps.TypeRingBuf, 0, 0, pageSize),
		storage(maps.TypeInodeStorage),
		storage(maps.TypeTaskStorage),
		simple(maps.TypeBloomFilter, 0, 4, 1),
		simple(maps.TypeUserRingBuf, 0, 0, pageSize),
		storage(maps.TypeCgrpStorage),
		arena,
		simple(maps.TypeInsnArray, 4, maps.InsnArraySize, 1),
		rhash,
	}
}

func mapKey(t maps.Type) string { return tableKey("map", since.MapTypes, int64(t)) }

// probeMapTypes creates a map of every type, with the control of an array.
func (p *prober) probeMapTypes() error {
	ctl, err := p.mapObs(simple(maps.TypeArray, 4, 4, 1).attr)
	if err != nil {
		return err
	}
	for _, r := range mapRecipes() {
		probe, err := p.mapObs(r.attr)
		if err != nil {
			return err
		}
		rec := probeRecord{Key: mapKey(r.typ), Kind: kindMap, Obs: []namedObs{{"probe", probe}}}
		for i, alt := range r.alts {
			if probe.Loaded {
				break
			}
			o, err := p.mapObs(alt)
			if err != nil {
				return err
			}
			if o.Loaded {
				probe = o
			}
			rec.Obs = append(rec.Obs, namedObs{fmt.Sprintf("alt%d", i+1), o})
		}
		rec.Obs = append(rec.Obs, namedObs{"control", ctl})
		if r.mode != "" {
			rec.Params = map[string]string{"mode": r.mode}
		}
		v := p.finish(rec)
		p.b.SetMapType(r.typ, v.State)
	}
	// A type no kernel has.
	probe, err := p.mapObs(simple(9999, 4, 4, 1).attr)
	if err != nil {
		return err
	}
	p.canary(probeRecord{Key: "map:9999", Kind: kindMap, Obs: []namedObs{{"probe", probe}, {"control", ctl}}})
	return nil
}

// flagProbe describes how a map flag is probed: the map to create with and
// without it, and the map type that the flag belongs to.
type flagProbe struct {
	flag uint32
	name string
	gate maps.Type
	with func() mapRecipe
}

// Map flags, from include/uapi/linux/bpf.h.
const (
	flagNoPrealloc    = 1 << 0
	flagNoCommonLRU   = 1 << 1
	flagNumaNode      = 1 << 2
	flagRdonly        = 1 << 3
	flagWronly        = 1 << 4
	flagStackBuildID  = 1 << 5
	flagZeroSeed      = 1 << 6
	flagRdonlyProg    = 1 << 7
	flagWronlyProg    = 1 << 8
	flagClone         = 1 << 9
	flagMmapable      = 1 << 10
	flagPreserveElems = 1 << 11
	flagInnerMap      = 1 << 12
	flagLink          = 1 << 13
	flagPathFD        = 1 << 14
	flagVtypeBTFObjFD = 1 << 15
	flagTokenFD       = 1 << 16
	flagSegvOnFault   = 1 << 17
	flagNoUserConv    = 1 << 18
)

// flagProbes lists the map flags with a recipe. BPF_F_PATH_FD is not a map
// flag but one of BPF_OBJ_GET; it is probed apart.
func flagProbes() []flagProbe {
	on := func(r mapRecipe, flags uint32) func() mapRecipe {
		return func() mapRecipe { r.attr.MapFlags |= flags; return r }
	}
	perf := simple(maps.TypePerfEventArray, 4, 4, 1)
	hash := simple(maps.TypeHash, 4, 4, 1)
	lru := simple(maps.TypeLRUHash, 4, 4, 1)
	arr := simple(maps.TypeArray, 4, 4, 1)
	stack := simple(maps.TypeStackTrace, 4, 32, 1)
	arena := simple(maps.TypeArena, 0, 0, 1)
	arena.attr.MapFlags = flagMmapable
	structOps := simple(maps.TypeStructOps, 4, 4, 1)
	structOps.attr.BTFVmlinuxValueID, structOps.mode = 1, "structops"
	vtype := structOps
	vtype.attr.ValueTypeBTFObjFD = -1
	token := arr
	token.attr.MapTokenFD, token.mode = -1, "badfd"
	return []flagProbe{
		{flagNoPrealloc, "no_prealloc", maps.TypeHash, on(hash, flagNoPrealloc)},
		{flagNoCommonLRU, "no_common_lru", maps.TypeLRUHash, on(lru, flagNoCommonLRU)},
		{flagNumaNode, "numa_node", maps.TypeArray, on(arr, flagNumaNode)},
		{flagRdonly, "rdonly", maps.TypeArray, on(arr, flagRdonly)},
		{flagWronly, "wronly", maps.TypeArray, on(arr, flagWronly)},
		{flagStackBuildID, "stack_build_id", maps.TypeStackTrace, on(stack, flagStackBuildID)},
		{flagZeroSeed, "zero_seed", maps.TypeHash, on(hash, flagZeroSeed)},
		{flagRdonlyProg, "rdonly_prog", maps.TypeArray, on(arr, flagRdonlyProg)},
		{flagWronlyProg, "wronly_prog", maps.TypeArray, on(arr, flagWronlyProg)},
		{flagClone, "clone", maps.TypeSkStorage, on(storage(maps.TypeSkStorage), flagClone)},
		{flagMmapable, "mmapable", maps.TypeArray, on(arr, flagMmapable)},
		{flagPreserveElems, "preserve_elems", maps.TypePerfEventArray, on(perf, flagPreserveElems)},
		{flagInnerMap, "inner_map", maps.TypeArray, on(arr, flagInnerMap)},
		{flagLink, "link", maps.TypeStructOps, on(structOps, flagLink)},
		{flagVtypeBTFObjFD, "vtype_btf_obj_fd", maps.TypeStructOps, on(vtype, flagVtypeBTFObjFD)},
		{flagTokenFD, "token_fd", maps.TypeArray, on(token, flagTokenFD)},
		{flagSegvOnFault, "segv_on_fault", maps.TypeArena, on(arena, flagSegvOnFault)},
		{flagNoUserConv, "no_user_conv", maps.TypeArena, on(arena, flagNoUserConv)},
	}
}

// bpfObjAttr is the BPF_OBJ_GET part of union bpf_attr.
type bpfObjAttr struct {
	Pathname  uint64
	BPFFD     uint32
	FileFlags uint32
	PathFD    int32
}

// objGetObs calls BPF_OBJ_GET on a path that does not exist.
func (p *prober) objGetObs(flags uint32, pathFD int32) (probeObs, error) {
	return p.attempt(func() (probeObs, error) {
		// A relative path, which a directory descriptor changes the meaning of.
		path := append([]byte("loadcheck-probe-nonexistent"), 0)
		attr := bpfObjAttr{Pathname: uint64(uintptr(unsafe.Pointer(&path[0]))), FileFlags: flags, PathFD: pathFD}
		fd, errno := bpfSyscall(unix.BPF_OBJ_GET, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
		if errno == 0 {
			_ = unix.Close(fd)
		}
		return probeObs{Loaded: errno == 0, Errno: errno}, nil
	})
}

// probeMapFlags creates maps with the flags, and compares with the same map
// without.
func (p *prober) probeMapFlags() error {
	for _, fp := range flagProbes() {
		with := fp.with()
		without := with
		without.attr.MapFlags &^= fp.flag
		switch fp.flag {
		case flagVtypeBTFObjFD:
			without.attr.ValueTypeBTFObjFD = 0
		case flagTokenFD:
			without.attr.MapTokenFD = 0
		}
		probe, err := p.mapObs(with.attr)
		if err != nil {
			return err
		}
		ctl, err := p.mapObs(without.attr)
		if err != nil {
			return err
		}
		rec := probeRecord{
			Key: tableKey("mapFlag", since.MapFlags, int64(fp.flag)), Kind: kindMapFlag,
			Obs:    []namedObs{{"probe", probe}, {"control", ctl}},
			Params: map[string]string{"mode": with.mode},
		}
		if p.state[mapKey(fp.gate)] == features.Absent {
			rec.Params["gateAbsent"] = "1"
		}
		v := p.finish(rec)
		p.b.SetMapFlag(fp.flag, v.State)
	}
	// BPF_F_PATH_FD belongs to BPF_OBJ_GET and BPF_OBJ_PIN.
	probe, err := p.objGetObs(flagPathFD, -1)
	if err != nil {
		return err
	}
	ctl, err := p.objGetObs(0, 0)
	if err != nil {
		return err
	}
	v := p.finish(probeRecord{
		Key: tableKey("mapFlag", since.MapFlags, flagPathFD), Kind: kindObjGet,
		Obs: []namedObs{{"probe", probe}, {"control", ctl}},
	})
	p.b.SetMapFlag(flagPathFD, v.State)
	return nil
}

// probeBTFKinds loads a blob with a type of every kind.
func (p *prober) probeBTFKinds() error {
	load := func(blob []byte) (probeObs, error) {
		return p.attempt(func() (probeObs, error) {
			fd, errno, log := loadBTF(blob)
			if errno == 0 {
				_ = unix.Close(fd)
				return probeObs{Loaded: true}, nil
			}
			return probeObs{Errno: errno, Log: logTail(log)}, nil
		})
	}
	base, _ := btfKindBlob(features.BTFInt)
	ctl, err := load(base)
	if err != nil {
		return err
	}
	for _, e := range since.BTFKinds {
		blob, ok := btfKindBlob(features.BTFKind(e.ID))
		if !ok {
			continue
		}
		probe, err := load(blob)
		if err != nil {
			return err
		}
		v := p.finish(probeRecord{
			Key: tableKey("btf", since.BTFKinds, e.ID), Kind: kindBTF,
			Obs: []namedObs{{"probe", probe}, {"control", ctl}},
		})
		p.b.SetBTFKind(features.BTFKind(e.ID), v.State)
	}
	return nil
}

// isaOutcome is the result of one instruction set check.
type isaOutcome struct {
	Record  probeRecord
	Verdict verdict
	Probe   probeObs
	Control probeObs

	// Result and ControlResult are the full results of loading the program
	// and the control, with the whole verifier log.
	Result        Result
	ControlResult Result
}

// runISA loads the program of a check and, when it is rejected, the control.
func (p *prober) runISA(c isaCheck) (isaOutcome, error) {
	out := isaOutcome{}
	spec := ProgramSpec{Type: isaProgType, Maps: c.maps, Instructions: c.prog, BTF: c.btf, FuncInfo: c.funcInfo}
	var res Result
	probe, err := p.attempt(func() (probeObs, error) {
		var err error
		var me *MapError
		res, err = LoadEBPF(spec, WithLogBuffer(4096, 1<<20))
		switch {
		case errors.As(err, &me):
			return probeObs{Errno: me.Errno, Log: mapFailed + ": " + me.Errno.Error()}, nil
		case err != nil:
			return probeObs{}, err
		}
		return probeObs{Loaded: res.Loaded, Errno: res.Errno, Log: logTail(res.Log)}, nil
	})
	if err != nil {
		return out, err
	}
	out.Result = res
	ctl := probeObs{}
	if !probe.Loaded {
		spec.Instructions, spec.BTF, spec.FuncInfo = c.control, nil, nil
		var cres Result
		ctl, err = p.attempt(func() (probeObs, error) {
			var me *MapError
			var err error
			cres, err = LoadEBPF(spec, WithLogBuffer(4096, 1<<20))
			switch {
			case errors.As(err, &me):
				return probeObs{Errno: me.Errno, Log: mapFailed + ": " + me.Errno.Error()}, nil
			case err != nil:
				return probeObs{}, err
			}
			return probeObs{Loaded: cres.Loaded, Errno: cres.Errno, Log: logTail(cres.Log)}, nil
		})
		if err != nil {
			return out, err
		}
		out.ControlResult = cres
	}
	rec := probeRecord{
		Key: "isa:" + c.feature.String(), Kind: kindISA,
		Obs:    []namedObs{{"probe", probe}, {"control", ctl}},
		Params: map[string]string{},
	}
	if c.present != "" {
		rec.Params["present"] = c.present
	}
	if c.blocked != "" {
		rec.Params["blocked"] = c.blocked
	}
	if c.mapGated {
		rec.Params["mapGated"] = "1"
	}
	out.Record, out.Probe, out.Control = rec, probe, ctl
	return out, nil
}

// probeISA loads a program per instruction set feature.
func (p *prober) probeISA() error {
	for _, c := range isaChecks() {
		out, err := p.runISA(c)
		if err != nil {
			return err
		}
		v := p.finish(out.Record)
		p.b.SetISA(c.feature, v.State)
	}
	return nil
}

// straightProgram returns n instructions: n-1 moves and the exit.
func straightProgram(n int) []ebpf.Instruction {
	prog := make([]ebpf.Instruction, n)
	for i := range prog[:n-1] {
		prog[i] = ebpf.Mov64Imm(ebpf.R0, 1)
	}
	prog[n-1] = ebpf.Exit()
	return prog
}

// probeLimits measures the largest program a privileged load may have: one
// that is 4096 instructions long, one of 4097 and, if that loads, one of
// 1,000,001. Only two limits have existed, 4096 and 1,000,000. The program
// of 4097 instructions is also the probe of [features.ISALargePrograms].
func (p *prober) probeLimits() error {
	var obs []namedObs
	for _, step := range []struct {
		name string
		n    int
	}{{"ctl", smallProgram}, {"plus1", smallProgram + 1}} {
		o, err := p.loadObs(ProgramSpec{Type: isaProgType, Instructions: straightProgram(step.n)})
		if err != nil {
			return err
		}
		obs = append(obs, namedObs{step.name, o})
	}
	if obs[1].Obs.Loaded {
		o, err := p.loadObs(ProgramSpec{Type: isaProgType, Instructions: straightProgram(largeProgram + 1)})
		if err != nil {
			return err
		}
		obs = append(obs, namedObs{"max", o})
	}
	rec := probeRecord{Key: "limit:max_insns", Kind: kindLimit, Obs: obs}
	v := p.decide(rec)
	p.addResult(ProbeResult{Key: "isa:large_programs", State: v.State, Detail: v.Why})
	p.b.SetISA(features.ISALargePrograms, v.State)
	res := ProbeResult{Key: "limit:max_insns", Detail: v.Why}
	if v.Value != 0 {
		res.State = features.Present
		p.b.SetLimit(features.LimitMaxInsns, v.Value)
	} else {
		p.b.Note("limit:max_insns", v.Why)
	}
	p.addResult(res)
	return nil
}
