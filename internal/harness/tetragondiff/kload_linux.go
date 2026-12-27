//go:build linux

package tetragondiff

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/object"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/internal/harness/loadcheck"
)

// The attributes of bpf(2) up to the fields the loader uses.
type (
	mapCreateAttr struct {
		MapType    uint32
		KeySize    uint32
		ValueSize  uint32
		MaxEntries uint32
		MapFlags   uint32
		InnerMapFD uint32
		NumaNode   uint32
		MapName    [16]byte
		MapIfindex uint32
		BTFFD      uint32
		BTFKeyType uint32
		BTFValType uint32
		BTFVmlinux uint32
		MapExtra   uint64
	}
	elemAttr struct {
		MapFD uint32
		_     uint32
		Key   uint64
		Value uint64
		Flags uint64
	}
	progLoadAttr struct {
		ProgType           uint32
		InsnCnt            uint32
		Insns              uint64
		License            uint64
		LogLevel           uint32
		LogSize            uint32
		LogBuf             uint64
		KernVersion        uint32
		ProgFlags          uint32
		ProgName           [16]byte
		ProgIfindex        uint32
		ExpectedAttachType uint32
		ProgBTFFD          uint32
		FuncInfoRecSize    uint32
		FuncInfo           uint64
		FuncInfoCnt        uint32
		LineInfoRecSize    uint32
		LineInfo           uint64
		LineInfoCnt        uint32
		AttachBTFID        uint32
	}
	btfLoadAttr struct {
		BTF      uint64
		LogBuf   uint64
		BTFSize  uint32
		LogSize  uint32
		LogLevel uint32
		_        uint32
	}
	freezeAttr struct{ MapFD uint32 }
)

func bpfCall(cmd int, attr unsafe.Pointer, size uintptr) (int, syscall.Errno) {
	r, _, e := unix.Syscall(unix.SYS_BPF, uintptr(cmd), uintptr(attr), size)
	if e != 0 {
		return -1, e
	}
	return int(r), 0
}

// progSleepable is BPF_F_SLEEPABLE.
const progSleepable = 1 << 4

// sharedMapNames are the maps the sensor creates once and loads into the entry
// and the return object alike. The pure-Go machines share the same three.
var sharedMapNames = []string{"retprobe_map", "process_call_heap", "socktrack_map"}

// kernelObject is an object that is loaded into the running kernel: its maps,
// created once, and the programs asked for, loaded against them. It is what
// loadcheck.LoadCollection does for one object, with two differences the
// differential needs. A map can be one that another object made (the maps of
// sharedMapNames, which the entry and the return programs share), and the
// weak kfuncs and ksyms of the programs are resolved against the BTF of the
// running kernel before they load, the way libbpf does it.
type kernelObject struct {
	coll  *object.Collection
	btfFD int

	// fds are the map descriptors by index in coll.Maps, -1 for a map that was
	// not created, and owned says which of them this object closes.
	fds   []int
	owned []bool

	// maps are the descriptors by name.
	maps map[string]int

	// progs are the descriptors of the loaded programs, refused the reason
	// the kernel gave for each program it did not load.
	progs   map[string]int
	refused map[string]string

	// stats are the verifier's statistics of every program that was asked
	// for, loaded or refused, by name. A kernel that does not report them
	// leaves the program out.
	stats map[string]VerifierStats

	// inner are the inner maps made through the writer.
	inner []int
}

// loadKernelObject creates the maps of coll and loads the programs called
// names. A map whose name is in shared and that is not global data is the
// descriptor given there instead of a new map. A program of the LSM type is
// loaded for the hook lsmHook: the BTF id of bpf_lsm_<hook> in the running
// kernel is its attach target. A program that the kernel rejects is not an
// error: see refused.
func loadKernelObject(coll *object.Collection, names []string, shared map[string]int, lsmHook string) (*kernelObject, error) {
	raiseMemlock()
	k := &kernelObject{coll: coll, btfFD: -1, maps: map[string]int{}, progs: map[string]int{}, refused: map[string]string{}, stats: map[string]VerifierStats{}}
	ok := false
	defer func() {
		if !ok {
			k.Close()
		}
	}()

	if coll.BTF != nil {
		kv, _ := loadcheck.RunningKernel()
		blob, err := loadcheck.FixupBTF(slices.Clone(coll.BTF.Raw()), datasecLayout(coll.BTF), kv)
		if err != nil {
			return nil, fmt.Errorf("fixing up the BTF: %w", err)
		}
		if err := loadcheck.StaticFuncs(blob, coll.BTF); err != nil {
			return nil, fmt.Errorf("fixing up the BTF: %w", err)
		}
		if err := loadcheck.SanitizeBTF(blob, btfSanitizeFor(kv)); err != nil {
			return nil, fmt.Errorf("sanitizing the BTF: %w", err)
		}
		fd, log, err := loadBTF(blob)
		if err != nil {
			return nil, fmt.Errorf("the kernel refused the BTF of the object: %w\n%s", err, tailLines(log, 8))
		}
		k.btfFD = fd
	}

	for _, m := range coll.Maps {
		fd, own := -1, false
		switch {
		case m.Err != nil || len(m.JumpTable) > 0:
		case !m.Internal && shared[m.Name] > 0:
			fd = shared[m.Name]
		default:
			var err error
			if fd, err = k.createMap(m); err != nil {
				return nil, fmt.Errorf("map %s: %w", m.Name, err)
			}
			own = true
		}
		k.fds = append(k.fds, fd)
		k.owned = append(k.owned, own)
		if fd >= 0 {
			k.maps[m.Name] = fd
		}
	}

	for _, name := range names {
		p := coll.Program(name)
		if p == nil {
			return nil, fmt.Errorf("the object has no program %q", name)
		}
		if p.Err != nil {
			return nil, fmt.Errorf("program %s: %w", name, p.Err)
		}
		kv, _ := loadcheck.RunningKernel()
		main, err := DropCEL(kv, p.Subprograms, p.Instructions)
		if err != nil {
			return nil, fmt.Errorf("program %s: %w", name, err)
		}
		if len(main) != len(p.Instructions) {
			// Only the record of the program itself is left.
			p.Instructions, p.Subprograms, p.FuncInfo = main, nil, p.FuncInfo[:min(1, len(p.FuncInfo))]
		}
		insns, err := k.prepare(p)
		if err != nil {
			return nil, fmt.Errorf("program %s: %w", name, err)
		}
		fi, err := FuncInfoOf(coll, p)
		if err != nil {
			return nil, err
		}
		var attachID uint32
		if p.Type == progs.TypeLSM {
			id, err := loadcheck.VmlinuxFuncID("bpf_lsm_" + lsmHook)
			if err != nil {
				return nil, skipf("the kernel has no LSM hook %s: %v", lsmHook, err)
			}
			attachID = id
		}
		fd, log, errno := k.loadProgram(p, insns, fi, attachID)
		st, haveStats := ParseStats(log)
		if haveStats {
			k.stats[name] = st
		}
		if errno != 0 {
			why := fmt.Sprintf("%v:\n%s", errno, tailLines(log, 30))
			if haveStats {
				why += "\nverifier: " + st.String()
			}
			k.refused[name] = why
			continue
		}
		k.progs[name] = fd
	}
	ok = true
	return k, nil
}

// datasecLayout is the layout of the data sections that the BTF of an object
// gives, after ebpf/object fixed them up from the ELF symbols.
func datasecLayout(b *btf.Spec) loadcheck.DatasecLayout {
	return func(section string) (uint32, map[string]uint32, bool) {
		ds := b.Datasec(section)
		if ds == nil || ds.Size == 0 {
			return 0, nil, false
		}
		offs := map[string]uint32{}
		for _, si := range ds.Secs {
			if v := b.Type(si.Type); v != nil {
				offs[v.Name] = si.Offset
			}
		}
		return ds.Size, offs, true
	}
}

// Close closes what the object owns.
func (k *kernelObject) Close() {
	for _, fd := range k.progs {
		_ = unix.Close(fd)
	}
	for i, fd := range k.fds {
		if fd >= 0 && k.owned[i] {
			_ = unix.Close(fd)
		}
	}
	for _, fd := range k.inner {
		_ = unix.Close(fd)
	}
	if k.btfFD >= 0 {
		_ = unix.Close(k.btfFD)
	}
	k.progs, k.fds, k.inner, k.btfFD = map[string]int{}, nil, nil, -1
}

func raiseMemlock() {
	inf := ^uint64(0)
	_ = unix.Setrlimit(unix.RLIMIT_MEMLOCK, &unix.Rlimit{Cur: inf, Max: inf})
}

func loadBTF(blob []byte) (fd int, log []byte, err error) {
	attr := btfLoadAttr{BTF: uint64(uintptr(unsafe.Pointer(&blob[0]))), BTFSize: uint32(len(blob))}
	fd, errno := bpfCall(unix.BPF_BTF_LOAD, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	runtime.KeepAlive(blob)
	if errno == 0 {
		return fd, nil, nil
	}
	// The kernel logs every type it checks; ask for the log only to explain a
	// refusal.
	buf := make([]byte, 1<<20)
	attr.LogBuf, attr.LogSize, attr.LogLevel = uint64(uintptr(unsafe.Pointer(&buf[0]))), uint32(len(buf)), 1
	_, _ = bpfCall(unix.BPF_BTF_LOAD, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	runtime.KeepAlive(blob)
	runtime.KeepAlive(buf)
	return -1, buf, errno
}

// createMap creates the map of a spec the way libbpf does: with the size
// libbpf gives it, its BTF types when the kernel takes them, the contents of a
// global data section, which is frozen when it is read-only, and a template
// for the inner maps of a map of maps.
func (k *kernelObject) createMap(m *object.MapSpec) (int, error) {
	n, err := loadcheck.LibbpfMaxEntries(m.Type, m.MaxEntries)
	if err != nil {
		return -1, err
	}
	attr := mapCreateAttr{
		MapType: uint32(m.Type), KeySize: m.KeySize, ValueSize: m.ValueSize,
		MaxEntries: n, MapFlags: noPreallocFor(m), MapExtra: m.MapExtra,
	}
	copy(attr.MapName[:len(attr.MapName)-1], m.Name)
	if m.Inner != nil {
		in := m.Inner
		key, value, entries, flags, err := Template(in)
		if err != nil {
			return -1, fmt.Errorf("inner map template: %w", err)
		}
		tmpl, err := newMap(in.Type, key, value, entries, flags, "")
		if err != nil {
			return -1, fmt.Errorf("inner map template (type %v, key %d, value %d, max_entries %d, flags %#x): %w", in.Type, key, value, entries, flags, err)
		}
		defer func() { _ = unix.Close(tmpl) }()
		attr.InnerMapFD = uint32(tmpl)
	}
	fd := -1
	if k.btfFD >= 0 && m.Value != 0 {
		withBTF := attr
		withBTF.BTFFD, withBTF.BTFKeyType, withBTF.BTFValType = uint32(k.btfFD), m.Key, m.Value
		if r, errno := bpfCall(unix.BPF_MAP_CREATE, unsafe.Pointer(&withBTF), unsafe.Sizeof(withBTF)); errno == 0 {
			fd = r
		}
	}
	if fd < 0 {
		r, errno := bpfCall(unix.BPF_MAP_CREATE, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
		if errno != 0 {
			return -1, errno
		}
		fd = r
	}
	if m.Internal && len(m.Init) > 0 {
		if errno := updateElem(fd, make([]byte, max(m.KeySize, 4)), m.Init); errno != 0 {
			_ = unix.Close(fd)
			return -1, fmt.Errorf("filling the section: %w", errno)
		}
		if m.ReadOnly {
			f := freezeAttr{MapFD: uint32(fd)}
			if _, errno := bpfCall(unix.BPF_MAP_FREEZE, unsafe.Pointer(&f), unsafe.Sizeof(f)); errno != 0 {
				_ = unix.Close(fd)
				return -1, fmt.Errorf("freezing the section: %w", errno)
			}
		}
	}
	return fd, nil
}

// newMap creates a map without BTF.
func newMap(t maps.Type, key, value, entries, flags uint32, name string) (int, error) {
	attr := mapCreateAttr{MapType: uint32(t), KeySize: key, ValueSize: value, MaxEntries: entries, MapFlags: flags}
	copy(attr.MapName[:len(attr.MapName)-1], name)
	fd, errno := bpfCall(unix.BPF_MAP_CREATE, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	if errno != 0 {
		return -1, errno
	}
	return fd, nil
}

// updateElem stores value under key with BPF_ANY.
func updateElem(fd int, key, value []byte) syscall.Errno {
	attr := elemAttr{
		MapFD: uint32(fd),
		Key:   uint64(uintptr(unsafe.Pointer(&key[0]))),
		Value: uint64(uintptr(unsafe.Pointer(&value[0]))),
	}
	_, errno := bpfCall(unix.BPF_MAP_UPDATE_ELEM, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	runtime.KeepAlive(key)
	runtime.KeepAlive(value)
	return errno
}

// lookupElem reads the value under key, size bytes of it. It changes nothing in
// the map.
func lookupElem(fd int, key []byte, size int) ([]byte, syscall.Errno) {
	value := make([]byte, size)
	attr := elemAttr{
		MapFD: uint32(fd),
		Key:   uint64(uintptr(unsafe.Pointer(&key[0]))),
		Value: uint64(uintptr(unsafe.Pointer(&value[0]))),
	}
	_, errno := bpfCall(unix.BPF_MAP_LOOKUP_ELEM, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	runtime.KeepAlive(key)
	runtime.KeepAlive(value)
	return value, errno
}

// prepare returns the instructions of p with the map loads naming descriptors
// and the kfuncs and ksyms resolved.
func (k *kernelObject) prepare(p *object.Program) ([]ebpf.Instruction, error) {
	kv, _ := loadcheck.RunningKernel()
	insns := slices.Clone(LegacyHelpers(kv, p.Instructions))
	for i, ins := range insns {
		switch {
		case ins.Op == ebpf.OpLdImm64 && (ins.Src == ebpf.PseudoMapFD || ins.Src == ebpf.PseudoMapValue):
			idx := int(ins.Imm)
			if idx < 0 || idx >= len(k.fds) || k.fds[idx] < 0 {
				return nil, fmt.Errorf("instruction %d uses map %d, which was not created", i, idx)
			}
			// The map index sits in the low half, the value offset of a
			// map-value load in the high half of the 64-bit immediate.
			ins.Imm = int32(k.fds[idx]) //nolint:gosec // a descriptor.
			ins.Imm64 = ins.Imm64&^0xffffffff | uint64(uint32(k.fds[idx]))
		case ins.Op == ebpf.OpCall && ins.Src == ebpf.CallKfunc:
			ext, err := k.extern(ins.Imm)
			if err != nil {
				return nil, fmt.Errorf("instruction %d: %w", i, err)
			}
			// libbpf gives a weak kfunc that the kernel lacks the id 0, and
			// the verifier then drops the code the program guards with a
			// check of its existence.
			ins.Imm, ins.Off = 0, 0
			if id, err := loadcheck.VmlinuxFuncID(ext.Name); err == nil {
				ins.Imm = int32(id) //nolint:gosec // a BTF id.
			} else if !ext.Weak {
				return nil, fmt.Errorf("instruction %d: the kernel has no kfunc %s: %w", i, ext.Name, err)
			} else if kv, _ := loadcheck.RunningKernel(); PoisonWeakKfunc(kv) {
				// Before 6.1 the verifier refuses the id 0 even in code that
				// is never reached: call a helper that does not exist instead,
				// as libbpf does for a call it cannot resolve.
				ins.Src, ins.Imm = ebpf.CallHelper, PoisonHelper
			}
		case ins.Op == ebpf.OpLdImm64 && ins.Src == ebpf.PseudoBTFID:
			ext, err := k.extern(ins.Imm)
			if err != nil {
				return nil, fmt.Errorf("instruction %d: %w", i, err)
			}
			// libbpf resolves a ksym to the VAR of the BTF of the kernel,
			// which the verifier types (a per-CPU variable is a per-CPU
			// pointer). One the kernel lacks is 0 if the declaration is weak,
			// and the verifier then drops the code that checks for it.
			if id, found := kernelKsym(ext.Name); found {
				ins.Imm, ins.Imm64 = int32(id), uint64(id) //nolint:gosec // a BTF id.
			} else if ext.Weak {
				ins.Src, ins.Imm, ins.Imm64 = 0, 0, 0
			} else {
				return nil, fmt.Errorf("instruction %d: the kernel has no variable %s", i, ext.Name)
			}
		default:
			continue
		}
		insns[i] = ins
	}
	return insns, nil
}

func (k *kernelObject) extern(i int32) (object.Extern, error) {
	if i < 0 || int(i) >= len(k.coll.Externs) {
		return object.Extern{}, fmt.Errorf("extern %d is not in the object", i)
	}
	return *k.coll.Externs[i], nil
}

// maxAgain is how often a load that fails with EAGAIN is tried again.
const maxAgain = 20

// progLoad is BPF_PROG_LOAD. The verifier gives up with EAGAIN when a signal
// arrives, and the Go runtime sends itself signals to preempt goroutines, so a
// program that takes long to verify needs another try.
func progLoad(attr *progLoadAttr) (fd int, errno syscall.Errno) {
	for range maxAgain {
		fd, errno = bpfCall(unix.BPF_PROG_LOAD, unsafe.Pointer(attr), unsafe.Sizeof(*attr))
		if errno != syscall.EAGAIN && errno != syscall.EINTR {
			break
		}
	}
	return fd, errno
}

// loadProgram loads a program and returns the log of the verifier: the line
// of statistics for a program that loads, the whole log for one that the
// kernel refuses.
func (k *kernelObject) loadProgram(p *object.Program, insns []ebpf.Instruction, fi []btf.FuncInfo, attachID uint32) (fd int, log []byte, errno syscall.Errno) {
	code, err := ebpf.Encode(insns, binary.NativeEndian)
	if err != nil {
		return -1, []byte(err.Error()), syscall.EINVAL
	}
	license := k.coll.License
	if license == "" {
		license = "GPL"
	}
	lic := append([]byte(license), 0)
	attr := progLoadAttr{
		ProgType:           uint32(p.Type),
		InsnCnt:            uint32(len(code) / ebpf.SlotSize),
		Insns:              uint64(uintptr(unsafe.Pointer(&code[0]))),
		License:            uint64(uintptr(unsafe.Pointer(&lic[0]))),
		KernVersion:        k.coll.KernelVersion,
		ExpectedAttachType: uint32(p.AttachType),
		AttachBTFID:        attachID,
	}
	if p.Sleepable {
		attr.ProgFlags |= progSleepable
	}
	copy(attr.ProgName[:len(attr.ProgName)-1], p.Name)
	var funcInfo []byte
	if k.btfFD >= 0 {
		attr.ProgBTFFD = uint32(k.btfFD)
		if len(fi) > 0 {
			funcInfo = make([]byte, 8*len(fi))
			for i, f := range fi {
				binary.NativeEndian.PutUint32(funcInfo[8*i:], f.InsnOff)
				binary.NativeEndian.PutUint32(funcInfo[8*i+4:], f.TypeID)
			}
			attr.FuncInfoRecSize, attr.FuncInfoCnt = 8, uint32(len(fi))
			attr.FuncInfo = uint64(uintptr(unsafe.Pointer(&funcInfo[0])))
		}
	}
	defer runtime.KeepAlive(code)
	defer runtime.KeepAlive(lic)
	defer runtime.KeepAlive(funcInfo)

	// First with the statistics only (BPF_LOG_STATS): the log is the one
	// line, so a small buffer does, and an accepted program reports it too.
	// A refusal is loaded again below, with the whole log.
	const logStats, logBasic = 4, 1
	stats := make([]byte, 64<<10)
	attr.LogLevel, attr.LogSize = logStats, uint32(len(stats))
	attr.LogBuf = uint64(uintptr(unsafe.Pointer(&stats[0])))
	fd, errno = progLoad(&attr)
	runtime.KeepAlive(stats)
	if errno == 0 {
		return fd, stats, 0
	}
	// Ask again with the whole log; the end of it says what the verifier did
	// not like. The kernel keeps the end of a log that does not fit.
	for size := 16 << 20; size <= 256<<20; size *= 4 {
		buf := make([]byte, size)
		attr.LogLevel, attr.LogSize = logBasic|logStats, uint32(size)
		attr.LogBuf = uint64(uintptr(unsafe.Pointer(&buf[0])))
		fd, e := progLoad(&attr)
		runtime.KeepAlive(buf)
		if e == 0 {
			return fd, buf, 0
		}
		log = buf
		if e != syscall.ENOSPC {
			errno = e
			break
		}
	}
	return -1, log, errno
}

// tailTargets returns the programs that the program arrays of the object name,
// by map name and slot.
func tailTargets(coll *object.Collection) (names []string, slots []tailSlot) {
	for _, m := range coll.Maps {
		for _, s := range m.Slots {
			if s.Program == "" {
				continue
			}
			slots = append(slots, tailSlot{Map: m.Name, Index: s.Index, Program: s.Program})
			if !slices.Contains(names, s.Program) {
				names = append(names, s.Program)
			}
		}
	}
	return names, slots
}

type tailSlot struct {
	Map     string
	Index   uint32
	Program string
}

// link puts the loaded programs in the slots of the program arrays, as the
// object names them.
func (k *kernelObject) link(slots []tailSlot) error {
	for _, s := range slots {
		pfd, ok := k.progs[s.Program]
		if !ok {
			continue // refused: the slot stays empty
		}
		mfd, ok := k.maps[s.Map]
		if !ok {
			return fmt.Errorf("program array %s was not created", s.Map)
		}
		if errno := updateElem(mfd, binary.NativeEndian.AppendUint32(nil, s.Index), binary.NativeEndian.AppendUint32(nil, uint32(pfd))); errno != 0 { //nolint:gosec // a descriptor.
			return fmt.Errorf("program array %s[%d] = %s: %w", s.Map, s.Index, s.Program, errno)
		}
	}
	return nil
}

// tailLines returns the last n lines of a verifier log.
func tailLines(log []byte, n int) string {
	if i := bytes.IndexByte(log, 0); i >= 0 {
		log = log[:i]
	}
	lines := strings.Split(strings.TrimRight(string(log), "\n"), "\n")
	return strings.Join(lines[max(0, len(lines)-n):], "\n")
}

// errNoVmlinuxBTF is returned when the kernel has no BTF of its own.
var errNoVmlinuxBTF = errors.New("the kernel has no /sys/kernel/btf/vmlinux")

var kernelBTF struct {
	once sync.Once
	spec *btf.Spec
}

// kernelKsym resolves a ksym against the BTF of the running kernel.
func kernelKsym(name string) (uint32, bool) {
	kernelBTF.once.Do(func() { kernelBTF.spec, _ = btf.LoadFile(btf.KernelPath) })
	if kernelBTF.spec == nil {
		return 0, false
	}
	return KsymID(kernelBTF.spec, name)
}

// stubStaticBelow is the first release whose verifier takes the stubs of the
// CEL functions as global functions: it checks the BTF prototype of a global
// function, and the one the object declares for them (a pointer to a type that
// is not a struct) is refused by the older verifiers, which inline a static
// function instead.
var stubStaticBelow = bpf.KernelVersion{Major: 5, Minor: 15}

// btfSanitizeFor says how the BTF of an object is changed for the running
// kernel. Global functions are probed, as libbpf does, by loading a small BTF
// with one: a kernel that refuses it (before 5.6) gets every function static.
func btfSanitizeFor(kv bpf.KernelVersion) loadcheck.BTFSanitize {
	o := loadcheck.BTFSanitize{AllStatic: !btfGlobalFuncs()}
	if kv.Compare(stubStaticBelow) < 0 {
		o.Static = func(name string) bool { return strings.HasPrefix(name, "cel_expr_") }
	}
	return o
}

var globalFuncProbe struct {
	once sync.Once
	ok   bool
}

// btfGlobalFuncs reports whether the kernel takes a BTF with a global
// function: int f(void), with the linkage global.
func btfGlobalFuncs() bool {
	globalFuncProbe.once.Do(func() {
		le := binary.LittleEndian
		strs := "\x00int\x00f\x00"
		var types []byte
		for _, v := range []uint32{
			1, 1 << 24, 4, 0x20, // [1] int
			0, 13 << 24, 1, // [2] int (void)
			5, 12<<24 | 1, 2, // [3] a global function with that prototype
		} {
			types = le.AppendUint32(types, v)
		}
		var b []byte
		b = le.AppendUint16(b, 0xeb9f)
		b = append(b, 1, 0)
		for _, v := range []uint32{24, 0, uint32(len(types)), uint32(len(types)), uint32(len(strs))} { //nolint:gosec // small
			b = le.AppendUint32(b, v)
		}
		b = append(b, types...)
		b = append(b, strs...)
		fd, _, err := loadBTF(b)
		if err == nil {
			_ = unix.Close(fd)
			globalFuncProbe.ok = true
		}
	})
	return globalFuncProbe.ok
}

// tracingMapsFree is the first release whose verifier lets a tracing program
// use a hash map that allocates its elements at run time: before it, a kprobe
// or uprobe program is refused with "trace type programs with run-time
// allocated hash maps are unsafe".
var tracingMapsFree = bpf.KernelVersion{Major: 5, Minor: 11}

// noPreallocFor is the flags of the map of a spec. Before 5.11 a hash map the
// objects declare with BPF_F_NO_PREALLOC is made without the flag: the flag
// only says when the memory of the elements is taken, so the contents of the
// map are the same.
func noPreallocFor(m *object.MapSpec) uint32 {
	const noPrealloc = 1 // BPF_F_NO_PREALLOC
	kv, _ := loadcheck.RunningKernel()
	switch m.Type {
	case maps.TypeHash, maps.TypePerCPUHash:
		if kv.Compare(tracingMapsFree) < 0 {
			return m.Flags &^ noPrealloc
		}
	}
	return m.Flags
}
