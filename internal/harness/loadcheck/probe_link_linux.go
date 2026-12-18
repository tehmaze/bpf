//go:build linux

package loadcheck

import (
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// The probes of the attach types that BPF_PROG_ATTACH does not take and
// whose program types load with any expected attach type: the ones made for
// links, the program entries of the XDP maps and the links of struct_ops
// maps. See classifyAttach for what their answers mean.

// Ways of asking about an attach type besides BPF_PROG_ATTACH and the loads.
const (
	linkKprobeMulti = "kprobe_multi"
	linkUprobeMulti = "uprobe_multi"
	linkPerfEvent   = "perf_event"
	linkDevMap      = "devmap"
	linkCPUMap      = "cpumap"
	linkStructOps   = "struct_ops"
)

// attachLinks gives the attach types that have one of those ways.
var attachLinks = map[progs.AttachType]string{
	progs.AttachPerfEvent:          linkPerfEvent,
	progs.AttachTraceKprobeMulti:   linkKprobeMulti,
	progs.AttachTraceKprobeSession: linkKprobeMulti,
	progs.AttachTraceUprobeMulti:   linkUprobeMulti,
	progs.AttachTraceUprobeSession: linkUprobeMulti,
	progs.AttachXDPDevMap:          linkDevMap,
	progs.AttachXDPCPUMap:          linkCPUMap,
	progs.AttachStructOps:          linkStructOps,
}

// bpfLinkCreateAttr is the BPF_LINK_CREATE part of union bpf_attr, with the
// kprobe_multi and uprobe_multi members of its union laid over Extra. A
// kernel that has no member at an offset refuses the call while the bytes
// there are not zero, which is EINVAL as well.
type bpfLinkCreateAttr struct {
	ProgFD     uint32
	TargetFD   uint32
	AttachType uint32
	Flags      uint32
	Extra      [6]uint64
}

// faultAddr is a user address that is never mapped: the kernel's copy from
// it fails with EFAULT.
const faultAddr = 8

// linkArgs fills in the union of BPF_LINK_CREATE so that a kernel that knows
// the attach type fails on the arguments with an errno of its own: the
// descriptor of the perf event (EBADF), the symbols of kprobe_multi or the
// path of uprobe_multi (EFAULT).
func linkArgs(kind string, a *bpfLinkCreateAttr) {
	a.TargetFD = badFD
	switch kind {
	case linkKprobeMulti:
		// flags, cnt; syms; addrs; cookies.
		a.Extra[0] = 1 << 32
		a.Extra[1] = faultAddr
	case linkUprobeMulti:
		// path; offsets; ref_ctr_offsets; cookies; cnt, flags; pid.
		a.Extra[0] = faultAddr
		a.Extra[1] = faultAddr
		a.Extra[4] = 1
	}
}

// linkProgType is the program type whose program is linked.
func linkProgType(kind string) progs.Type {
	if kind == linkPerfEvent {
		return progs.TypePerfEvent
	}
	return progs.TypeKprobe
}

// linkObs loads r0 = 0; exit with the attach type as its expected attach
// type and calls BPF_LINK_CREATE with it. The program types of these attach
// types load with any expected attach type.
func (p *prober) linkObs(at progs.AttachType, kind string) ([]namedObs, error) {
	var prog probeObs
	link, err := p.attempt(func() (probeObs, error) {
		expected := at
		if kind == linkPerfEvent {
			expected = 0
		}
		pr, res, err := LoadProgram(ret0Spec(linkProgType(kind), expected, 0), WithLogBuffer(4096, 1<<20))
		if err != nil {
			return probeObs{}, err
		}
		prog = probeObs{Loaded: res.Loaded, Errno: res.Errno, Log: logTail(res.Log)}
		if pr == nil {
			return probeObs{}, nil
		}
		defer func() { _ = pr.Close() }()
		attr := bpfLinkCreateAttr{ProgFD: uint32(pr.fd), AttachType: uint32(at)}
		linkArgs(kind, &attr)
		fd, errno := bpfSyscall(unix.BPF_LINK_CREATE, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
		if errno == 0 {
			_ = unix.Close(fd)
		}
		return probeObs{Loaded: errno == 0, Errno: errno}, nil
	})
	if err != nil {
		return nil, err
	}
	if !prog.Loaded {
		return []namedObs{{"prog", prog}}, nil
	}
	return []namedObs{{"prog", prog}, {"link", link}}, nil
}

// xdpMapVal is struct bpf_devmap_val and struct bpf_cpumap_val: an ifindex
// or a queue size, then the descriptor of the program for the entry.
type xdpMapVal struct {
	First  uint32
	ProgFD int32
}

// loIfindex is the index of the loopback device, which every network
// namespace has first.
const loIfindex = 1

// cpumapQsize is the queue size of the cpumap entry.
const cpumapQsize = 192

// bpfMapElemUpdateAttr is the BPF_MAP_UPDATE_ELEM part of union bpf_attr.
type bpfMapElemUpdateAttr struct {
	MapFD uint32
	_     uint32
	Key   uint64
	Value uint64
	Flags uint64
}

// xdpMapObs creates a devmap or cpumap whose value holds a program, the same
// map with the old value of four bytes (the control), and stores an entry
// with an XDP program whose expected attach type is at in the first. Kernels
// before the attach type take only the old value.
func (p *prober) xdpMapObs(at progs.AttachType, kind string) ([]namedObs, error) {
	typ := maps.TypeDevMap
	first := uint32(loIfindex)
	if kind == linkCPUMap {
		typ, first = maps.TypeCPUMap, cpumapQsize
	}
	ctl, err := p.mapObs(simple(typ, 4, 4, 1).attr)
	if err != nil {
		return nil, err
	}
	vmap, err := p.mapObs(simple(typ, 4, 8, 1).attr)
	if err != nil {
		return nil, err
	}
	obs := []namedObs{{"vmap", vmap}, {"vmapctl", ctl}}
	if !vmap.Loaded {
		return obs, nil
	}
	var prog probeObs
	update, err := p.attempt(func() (probeObs, error) {
		pr, res, err := LoadProgram(ret0Spec(progs.TypeXDP, at, 0), WithLogBuffer(4096, 1<<20))
		if err != nil {
			return probeObs{}, err
		}
		prog = probeObs{Loaded: res.Loaded, Errno: res.Errno, Log: logTail(res.Log)}
		if pr == nil {
			return probeObs{}, nil
		}
		defer func() { _ = pr.Close() }()
		raiseMemlock()
		mattr := probeMapAttr{MapType: uint32(typ), KeySize: 4, ValueSize: 8, MaxEntries: 1}
		mfd, errno := bpfSyscall(unix.BPF_MAP_CREATE, unsafe.Pointer(&mattr), unsafe.Sizeof(mattr))
		if errno != 0 {
			return probeObs{Errno: errno, Log: mapFailed + ": " + errno.Error()}, nil
		}
		defer func() { _ = unix.Close(mfd) }()
		key := uint32(0)
		val := xdpMapVal{First: first, ProgFD: int32(pr.fd)}
		attr := bpfMapElemUpdateAttr{
			MapFD: uint32(mfd),
			Key:   uint64(uintptr(unsafe.Pointer(&key))),
			Value: uint64(uintptr(unsafe.Pointer(&val))),
		}
		_, errno = bpfSyscall(unix.BPF_MAP_UPDATE_ELEM, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
		runtime.KeepAlive(&key)
		runtime.KeepAlive(&val)
		return probeObs{Loaded: errno == 0, Errno: errno}, nil
	})
	if err != nil {
		return nil, err
	}
	obs = append(obs, namedObs{"prog", prog})
	if prog.Loaded {
		obs = append(obs, namedObs{"vupdate", update})
	}
	return obs, nil
}

// structOpsLinkObs creates a struct_ops map with BPF_F_LINK and without, the
// recipe of the map flag. The flag makes the map one that BPF_LINK_CREATE
// attaches with BPF_STRUCT_OPS, and the two came in the same change.
func (p *prober) structOpsLinkObs() ([]namedObs, error) {
	r := simple(maps.TypeStructOps, 4, 4, 1)
	r.attr.BTFVmlinuxValueID = 1
	ctl, err := p.mapObs(r.attr)
	if err != nil {
		return nil, err
	}
	r.attr.MapFlags = flagLink
	flag, err := p.mapObs(r.attr)
	if err != nil {
		return nil, err
	}
	return []namedObs{{"linkflag", flag}, {"linkflagctl", ctl}}, nil
}

// attachLinkObs runs the probe of attachLinks for an attach type, if it has
// one.
func (p *prober) attachLinkObs(at progs.AttachType) ([]namedObs, error) {
	switch kind := attachLinks[at]; kind {
	case linkKprobeMulti, linkUprobeMulti, linkPerfEvent:
		return p.linkObs(at, kind)
	case linkDevMap, linkCPUMap:
		return p.xdpMapObs(at, kind)
	case linkStructOps:
		return p.structOpsLinkObs()
	}
	return nil, nil
}
