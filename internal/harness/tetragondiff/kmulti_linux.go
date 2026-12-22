//go:build linux

package tetragondiff

import (
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/internal/harness/tetragonvm/bpfpolicy"
)

// Constants of the kprobe_multi link (uapi linux/bpf.h).
const (
	attachTraceKprobeMulti = 42
	kprobeMultiReturn      = 1 // BPF_F_KPROBE_MULTI_RETURN
	progTypeKprobe         = 2
)

// linkMultiAttr is the BPF_LINK_CREATE part of union bpf_attr with the
// kprobe_multi members.
type linkMultiAttr struct {
	ProgFD     uint32
	TargetFD   uint32
	AttachType uint32
	Flags      uint32
	MultiFlags uint32
	Cnt        uint32
	Syms       uint64
	Addrs      uint64
	Cookies    uint64
}

// linkKprobeMulti links the program to the symbols with one cookie each and
// returns the descriptor of the link. ret selects the return probes.
func linkKprobeMulti(progFD int, syms []string, cookies []uint64, ret bool) (int, error) {
	ptrs := make([]*byte, len(syms))
	for i, s := range syms {
		b, err := unix.BytePtrFromString(s)
		if err != nil {
			return -1, err
		}
		ptrs[i] = b
	}
	attr := linkMultiAttr{
		ProgFD: uint32(progFD), AttachType: attachTraceKprobeMulti, //nolint:gosec // a descriptor
		Cnt: uint32(len(syms)), //nolint:gosec // a small count
	}
	if ret {
		attr.MultiFlags = kprobeMultiReturn
	}
	if len(syms) > 0 {
		attr.Syms = uint64(uintptr(unsafe.Pointer(&ptrs[0])))
		attr.Cookies = uint64(uintptr(unsafe.Pointer(&cookies[0])))
	}
	fd, errno := bpfCall(unix.BPF_LINK_CREATE, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	runtime.KeepAlive(ptrs)
	runtime.KeepAlive(cookies)
	if errno != 0 {
		return -1, fmt.Errorf("linking %d symbols with kprobe multi: %w", len(syms), errno)
	}
	return fd, nil
}

var multiProbe struct {
	once sync.Once
	err  error
}

// kprobeMultiSupport is the agent's probe for kprobe multi: a program of the
// kprobe type with the expected attach type kprobe_multi that loads, and a link
// of it to vprintk that works. The error says which step failed.
func kprobeMultiSupport() error {
	multiProbe.once.Do(func() {
		code, err := ebpf.Encode([]ebpf.Instruction{
			{Op: 0xb7}, // r0 = 0
			{Op: 0x95}, // exit
		}, binary.NativeEndian)
		if err != nil {
			multiProbe.err = err
			return
		}
		lic := []byte("MIT\x00")
		attr := progLoadAttr{
			ProgType: progTypeKprobe, InsnCnt: uint32(len(code) / ebpf.SlotSize), //nolint:gosec // two slots
			Insns:              uint64(uintptr(unsafe.Pointer(&code[0]))),
			License:            uint64(uintptr(unsafe.Pointer(&lic[0]))),
			ExpectedAttachType: attachTraceKprobeMulti,
		}
		copy(attr.ProgName[:], "probe_multi")
		fd, errno := progLoad(&attr)
		runtime.KeepAlive(code)
		runtime.KeepAlive(lic)
		if errno != 0 {
			multiProbe.err = fmt.Errorf("a program with the attach type kprobe_multi does not load: %w", errno)
			return
		}
		defer func() { _ = unix.Close(fd) }()
		l, err := linkKprobeMulti(fd, []string{"vprintk"}, []uint64{0}, false)
		if err != nil {
			multiProbe.err = err
			return
		}
		_ = unix.Close(l)
	})
	return multiProbe.err
}

// newMultiRigs loads the hooks of the plan as the agent does by default: one
// program set of the kprobe-multi objects for all hooks, filled hook by hook,
// and two links, the entry program on the symbols of all hooks and the return
// program on those of the hooks that return, each symbol with the index of its
// hook as the attach cookie.
func newMultiRigs(dir string, plan *Plan, target *btf.Spec, kv bpf.KernelVersion) (out *rigs, err error) {
	if ok, why := plan.MultiUse(); !ok {
		return nil, skipf("the agent does not use kprobe multi for this policy: %s", why)
	}
	entryName, retName, ok, why := MultiObjects(kv)
	if !ok {
		return nil, skipf("%s", why)
	}
	if err := kprobeMultiSupport(); err != nil {
		note := fmt.Sprintf("the kernel has no kprobe multi, which the agent probes for: %v", err)
		if v, ok := ConfigOption(KernelConfig(), "CONFIG_FPROBE"); ok {
			note += "; CONFIG_FPROBE is " + v
		} else {
			note += "; CONFIG_FPROBE is not in /proc/config.gz"
		}
		return nil, skipf("%s", note)
	}
	paths, err := objectPaths(dir, kv, entryName, retName)
	if err != nil {
		return nil, err
	}
	entryPath, retPath := paths[0], paths[1]

	n := len(plan.Hooks)
	encs := make([]*bpfpolicy.Hook, n)
	rank := make([]uint32, n)
	nret := 0
	for i, h := range plan.Hooks {
		if encs[i], err = bpfpolicy.Encode(h); err != nil {
			return nil, fmt.Errorf("hook %d: %w", i, err)
		}
		encs[i].Mode = bpfpolicy.PolicyMode(plan.Policy)
		if h.Return {
			rank[i] = uint32(nret) //nolint:gosec // a small count
			nret++
		}
	}

	base := &rig{multi: true, index: 0}
	// Not the named result: a return of nil sets that before the cleanup.
	set := &rigs{plan: plan, base: base}
	defer func() {
		if err != nil {
			set.close()
		}
	}()

	rwEntry, err := LegacyRewrite(target, kv, entryPath)
	if err != nil {
		return nil, err
	}
	rwRet, err := LegacyRewrite(target, kv, retPath)
	if err != nil {
		return nil, err
	}
	if base.m, err = bpfpolicy.NewMultiMachine(entryPath, target, n, bpfpolicy.WithKernel(kv), bpfpolicy.WithInstructions(rwEntry), bpfpolicy.WithHooks(encs...)); err != nil {
		return nil, fmt.Errorf("the machine: %w", err)
	}
	for i := range encs {
		if err = base.m.LoadAt(uint32(i), encs[i]); err != nil { //nolint:gosec // a small count
			return nil, fmt.Errorf("the machine, hook %d: %w", i, err)
		}
	}
	if nret > 0 {
		if _, err = bpfpolicy.NewReturnMachine(retPath, target, nret, base.m, bpfpolicy.WithInstructions(rwRet)); err != nil {
			return nil, fmt.Errorf("the machine of the return probes: %w", err)
		}
		for i, h := range plan.Hooks {
			if h.Return {
				if err = base.m.LoadReturnAt(rank[i], encs[i]); err != nil {
					return nil, fmt.Errorf("the machine of the return probes, hook %d: %w", i, err)
				}
			}
		}
	}
	if base.layout, err = LayoutOf(base.m.Collection.BTF); err != nil {
		return nil, err
	}

	base.mapEntries = n
	if base.entry, err = base.loadKernel(entryPath, entryProgram, target, base.m, nil, ""); err != nil {
		return nil, err
	}
	// The kernel's configs carry the index of the hook plus one as the id of
	// its events, which is the only thing in an event that names its hook
	// (the machine's configs have none, and its events are not read for it).
	idOff, err := fieldSpan(base.m.Collection.BTF, "event_config", "func_id")
	if err != nil {
		return nil, err
	}
	base.tagged = true
	for i := range encs {
		w := idWriter{kernelWriter{base.entry}, idOff.off, func(key uint32) uint32 { return key + 1 }}
		if err = base.m.WriteHookTo(w, uint32(i), encs[i]); err != nil { //nolint:gosec // a small count
			return nil, fmt.Errorf("writing the maps of hook %d to the kernel: %w", i, err)
		}
	}
	if nret > 0 {
		shared := map[string]int{}
		for _, name := range sharedMapNames {
			if fd, ok := base.entry.maps[name]; ok {
				shared[name] = fd
			}
		}
		base.mapEntries = nret
		if base.ret, err = base.loadKernel(retPath, returnProgram, target, base.m.Return, shared, ""); err != nil {
			return nil, err
		}
		for i, h := range plan.Hooks {
			if h.Return {
				hook := uint32(i) //nolint:gosec // a small count
				w := idWriter{kernelWriter{base.ret}, idOff.off, func(uint32) uint32 { return hook + 1 }}
				if err = base.m.Return.WriteReturnHookTo(w, rank[i], encs[i]); err != nil {
					return nil, fmt.Errorf("writing the maps of the return probe of hook %d to the kernel: %w", i, err)
				}
			}
		}
	}
	if base.entryRing, err = base.openRing(base.entry); err != nil {
		return nil, err
	}
	if base.ret != nil {
		if base.retRing, err = base.openRing(base.ret); err != nil {
			return nil, err
		}
	}

	var syms, retSyms []string
	var cookies, retCookies []uint64
	for i, h := range plan.Hooks {
		sym, err := Symbol(h.Call, h.Syscall)
		if err != nil {
			return nil, skipf("%v", err)
		}
		syms, cookies = append(syms, sym), append(cookies, uint64(i))
		if h.Return {
			retSyms, retCookies = append(retSyms, sym), append(retCookies, uint64(rank[i]))
		}
	}
	link := func(fd int, syms []string, cookies []uint64, ret bool, what string) error {
		l, err := linkKprobeMulti(fd, syms, cookies, ret)
		if err != nil {
			if errors.Is(err, unix.ENOENT) {
				return skipf("%s: %v", what, err)
			}
			return fmt.Errorf("%s: %w", what, err)
		}
		base.links = append(base.links, l)
		return nil
	}
	if err = link(base.entry.progs[entryProgram], syms, cookies, false, "linking the entry program"); err != nil {
		return nil, err
	}
	if base.ret != nil {
		if err = link(base.ret.progs[returnProgram], retSyms, retCookies, true, "linking the return program"); err != nil {
			return nil, err
		}
	}

	for i, h := range plan.Hooks {
		v := &rig{
			hook: h, m: base.m, entry: base.entry, entryRing: base.entryRing, layout: base.layout,
			index: uint32(i), retIndex: rank[i], multi: true, owner: base, //nolint:gosec // a small count
		}
		if h.Return {
			v.ret, v.retRing = base.ret, base.retRing
		}
		set.rigs = append(set.rigs, v)
	}
	return set, nil
}
