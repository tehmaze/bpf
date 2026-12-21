//go:build linux

package loadcheck

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/cbpf"
	"github.com/tehmaze/bpf/ebpf"
)

// bpfMapCreateAttr is the part of union bpf_attr that BPF_MAP_CREATE needs
// on every kernel since 4.19 (up to map_name). Fields behind it, such as the
// BTF ids, stay zero: the kernel treats a short attribute as zero filled, and
// old kernels refuse unknown non-zero tails.
type bpfMapCreateAttr struct {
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

// bpfTestRunAttr is the BPF_PROG_TEST_RUN part of union bpf_attr up to
// ctx_out (Linux 5.10). Kernels that do not know the context fields take them
// as long as they are zero.
type bpfTestRunAttr struct {
	ProgFD      uint32
	Retval      uint32
	DataSizeIn  uint32
	DataSizeOut uint32
	DataIn      uint64
	DataOut     uint64
	Repeat      uint32
	Duration    uint32
	CtxSizeIn   uint32
	CtxSizeOut  uint32
	CtxIn       uint64
	CtxOut      uint64
}

// bpfMapElemAttr is the BPF_MAP_*_ELEM part of union bpf_attr.
type bpfMapElemAttr struct {
	MapFD uint32
	_     uint32
	Key   uint64
	Value uint64
	Flags uint64
}

// bpfProgLoadAttr is the BPF_PROG_LOAD part of union bpf_attr up to
// attach_prog_fd. Linux 4.19 knows the fields up to expected_attach_type and
// refuses (E2BIG) a longer attribute with a non-zero tail, so the BTF fields
// and the attach target stay zero unless the caller asks for them. Of the
// fields behind, only fd_array is set, and only when the caller asks for it.
type bpfProgLoadAttr struct {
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
	AttachProgFD       uint32
	CoreReloCnt        uint32
	FDArray            uint64
}

// bpfBTFLoadAttr is the BPF_BTF_LOAD part of union bpf_attr, without the log.
type bpfBTFLoadAttr struct {
	BTF      uint64
	LogBuf   uint64
	BTFSize  uint32
	LogSize  uint32
	LogLevel uint32
	_        uint32
}

func bpfSyscall(cmd int, attr unsafe.Pointer, size uintptr) (int, syscall.Errno) {
	r, _, e := unix.Syscall(unix.SYS_BPF, uintptr(cmd), uintptr(attr), size)
	if e != 0 {
		return -1, e
	}
	return int(r), 0
}

var (
	unameOnce    sync.Once
	unameRelease string
	unameKernel  bpf.KernelVersion
	unameCode    uint32
)

// release returns the running kernel's uname release, its major and minor
// version and the LINUX_VERSION_CODE that goes with it.
func release() (string, bpf.KernelVersion, uint32) {
	unameOnce.Do(func() {
		var u unix.Utsname
		if err := unix.Uname(&u); err != nil {
			return
		}
		unameRelease = string(u.Release[:bytes.IndexByte(u.Release[:], 0)])
		unameKernel, _ = bpf.ParseKernelVersion(unameRelease)
		var maj, mnr, patch int
		parts := strings.FieldsFunc(unameRelease, func(r rune) bool { return r < '0' || r > '9' })
		if len(parts) >= 3 {
			maj, _ = strconv.Atoi(parts[0])
			mnr, _ = strconv.Atoi(parts[1])
			patch, _ = strconv.Atoi(parts[2])
		}
		unameCode = uint32(maj<<16 | mnr<<8 | min(patch, 255))
	})
	return unameRelease, unameKernel, unameCode
}

// RunningKernel returns the release of the running kernel as uname reports
// it: the major and minor version, and the full release string such as
// "6.1.0-18-amd64".
func RunningKernel() (bpf.KernelVersion, string) {
	rel, k, _ := release()
	return k, rel
}

func newResult() Result {
	rel, k, _ := release()
	return Result{Release: rel, Kernel: k}
}

// maxAgain is how often a load that fails with EAGAIN is retried.
const maxAgain = 5

// minLogSize is the smallest log buffer the kernel accepts.
const minLogSize = 128

func newConfig(opts []Option) config {
	c := config{logLevel: 1, logSize: 1 << 16, logMax: 1 << 27}
	for _, o := range opts {
		o(&c)
	}
	// Kernels refuse (EINVAL, without a log) a buffer smaller than 128
	// bytes, which is not an error in the program.
	c.logSize = max(c.logSize, minLogSize)
	c.logMax = max(c.logMax, c.logSize)
	return c
}

var memlockOnce sync.Once

// raiseMemlock lifts RLIMIT_MEMLOCK, which kernels before 5.11 charge map and
// program memory to. It is best effort: without privilege nothing changes.
func raiseMemlock() {
	memlockOnce.Do(func() {
		inf := ^uint64(0)
		_ = unix.Setrlimit(unix.RLIMIT_MEMLOCK, &unix.Rlimit{Cur: inf, Max: inf})
	})
}

// createMap creates one map, with its inner template, initial value and
// freezing, and returns its file descriptor.
func createMap(m MapSpec) (int, syscall.Errno) {
	fd, _, errno := createMapBTF(m, -1)
	return fd, errno
}

// createMapBTF is createMap with the BTF loaded as btfFD (-1 for none): a
// map with a BTFValue is created with its BTF types, and when the kernel
// refuses that, without them, as libbpf retries. withBTF says which
// happened.
func createMapBTF(m MapSpec, btfFD int) (fd int, withBTF bool, errno syscall.Errno) {
	attr := bpfMapCreateAttr{
		MapType: uint32(m.Type), KeySize: m.KeySize, ValueSize: m.ValueSize,
		MaxEntries: m.MaxEntries, MapFlags: m.Flags, MapExtra: m.MapExtra,
	}
	copy(attr.MapName[:len(attr.MapName)-1], m.Name)
	if m.Inner != nil {
		inner, errno := createMap(*m.Inner)
		if errno != 0 {
			return -1, false, errno
		}
		defer func() { _ = unix.Close(inner) }()
		attr.InnerMapFD = uint32(inner)
	}
	if btfFD >= 0 && m.BTFValue != 0 {
		withBTF = true
		attr.BTFFD, attr.BTFKeyType, attr.BTFValType = uint32(btfFD), m.BTFKey, m.BTFValue
		fd, errno = bpfSyscall(unix.BPF_MAP_CREATE, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
		if errno != 0 {
			withBTF = false
			attr.BTFFD, attr.BTFKeyType, attr.BTFValType = 0, 0, 0
		}
	}
	if !withBTF {
		fd, errno = bpfSyscall(unix.BPF_MAP_CREATE, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
		if errno != 0 {
			return -1, false, errno
		}
	}
	if len(m.Init) > 0 {
		key := make([]byte, max(m.KeySize, 4))
		if errno := updateElem(fd, key, m.Init); errno != 0 {
			_ = unix.Close(fd)
			return -1, false, errno
		}
	}
	for i, v := range m.Elems {
		key := binary.NativeEndian.AppendUint32(nil, uint32(i))
		if errno := updateElem(fd, key, v); errno != 0 {
			_ = unix.Close(fd)
			return -1, false, errno
		}
	}
	if m.Freeze {
		freeze := struct{ fd uint32 }{uint32(fd)}
		if _, errno := bpfSyscall(unix.BPF_MAP_FREEZE, unsafe.Pointer(&freeze), unsafe.Sizeof(freeze)); errno != 0 {
			_ = unix.Close(fd)
			return -1, false, errno
		}
	}
	return fd, withBTF, 0
}

// updateElem stores value under key with BPF_ANY.
func updateElem(fd int, key, value []byte) syscall.Errno {
	attr := bpfMapElemAttr{
		MapFD: uint32(fd),
		Key:   uint64(uintptr(unsafe.Pointer(&key[0]))),
		Value: uint64(uintptr(unsafe.Pointer(&value[0]))),
	}
	_, errno := bpfSyscall(unix.BPF_MAP_UPDATE_ELEM, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	runtime.KeepAlive(key)
	runtime.KeepAlive(value)
	return errno
}

// fillSlots puts the programs and maps of the slots into their maps.
func fillSlots(specs []MapSpec, fds []int, opts []Option) error {
	for i, m := range specs {
		for _, s := range m.Slots {
			var fd int
			switch {
			case s.Program != nil:
				p, res, err := LoadProgram(*s.Program, opts...)
				if err == nil && p == nil {
					err = fmt.Errorf("the program was rejected: %w (%s)", res.Errno, lastLogLine(res.Log))
				}
				if err != nil {
					return &SlotError{Map: i, Index: s.Index, Err: err}
				}
				defer func() { _ = p.Close() }()
				fd = p.fd
			case s.Map >= 0 && s.Map < len(fds):
				fd = fds[s.Map]
			default:
				return &SlotError{Map: i, Index: s.Index, Err: fmt.Errorf("no map %d", s.Map)}
			}
			key := make([]byte, max(m.KeySize, 4))
			binary.NativeEndian.PutUint32(key, s.Index)
			val := binary.NativeEndian.AppendUint32(nil, uint32(fd))
			if errno := updateElem(fds[i], key, val); errno != 0 {
				return &SlotError{Map: i, Index: s.Index, Err: errno}
			}
		}
	}
	return nil
}

// lastLogLine returns the last non-empty line of a verifier log.
func lastLogLine(log string) string {
	lines := strings.Split(strings.TrimSpace(log), "\n")
	return lines[len(lines)-1]
}

// LoadEBPF asks the kernel to load spec, and reports whether it did.
//
// The maps of spec are created first and their file descriptors patched
// into a copy of the program (spec.Instructions is not modified). The
// program is loaded with the verifier log enabled; the log buffer grows on
// ENOSPC. Everything the call opens is closed before it returns: a loaded
// program is not kept, nor attached. See [LoadProgram] to keep it.
//
// A rejection by the kernel is not an error: the result has Loaded false,
// the errno, the log and the parsed [Result.Errors]. The error is non-nil
// only when the harness cannot ask the question: the program cannot be
// encoded, a map cannot be created (a [*MapError]), or the kernel refuses
// bpf(2) altogether (ENOSYS, EPERM: the error then wraps
// [ErrEBPFUnavailable]).
func LoadEBPF(spec ProgramSpec, opts ...Option) (Result, error) {
	p, res, err := LoadProgram(spec, opts...)
	if p != nil {
		_ = p.Close()
	}
	return res, err
}

// LoadProgram is [LoadEBPF], but it keeps a program that loads open, with
// its maps, so that the caller can seed the maps and run the program with
// [Program.TestRun]. The program is nil when the kernel rejected it or on
// error. The caller must Close it.
func LoadProgram(spec ProgramSpec, opts ...Option) (*Program, Result, error) {
	cfg := newConfig(opts)
	res := newResult()
	raiseMemlock()

	var fds []int
	keep := false
	defer func() {
		if keep {
			return
		}
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
	}()
	// The BTF comes first: the maps are created with their types in it.
	btfFD := -1
	if len(spec.BTF) > 0 {
		fd, errno, log := loadBTF(spec.BTF)
		if errno != 0 {
			res.BTF, res.BTFErrno, res.BTFLog = BTFDropped, errno, log
		} else {
			btfFD = fd
			defer func() { _ = unix.Close(btfFD) }()
			res.BTF = BTFUsed
		}
	}
	for i, m := range spec.Maps {
		fd, withBTF, errno := createMapBTF(m, btfFD)
		if errno != 0 {
			return nil, res, mapError(i, m, errno)
		}
		if btfFD >= 0 && m.BTFValue != 0 && !withBTF {
			res.MapBTFDropped = append(res.MapBTFDropped, i)
		}
		fds = append(fds, fd)
	}

	fd, res, err := loadInsns(spec, cfg, res, btfFD, fds)
	if err != nil || fd < 0 {
		return nil, res, err
	}
	if err := fillSlots(spec.Maps, fds, opts); err != nil {
		_ = unix.Close(fd)
		return nil, res, err
	}
	keep = true
	return &Program{fd: fd, maps: fds}, res, nil
}

// loadInsns loads the program of spec against maps that exist already: the
// map loads of its instructions name an entry of fds by index, and btfFD is
// the loaded BTF of the program or -1. It returns the program's file
// descriptor, or -1 with res.Errno set when the kernel rejected it.
func loadInsns(spec ProgramSpec, cfg config, res Result, btfFD int, fds []int) (int, Result, error) {
	insns := make([]ebpf.Instruction, len(spec.Instructions))
	copy(insns, spec.Instructions)
	for i, ins := range insns {
		if ins.Op != ebpf.OpLdImm64 || (ins.Src != ebpf.PseudoMapFD && ins.Src != ebpf.PseudoMapValue) {
			continue
		}
		idx := int(ins.Imm)
		if idx < 0 || idx >= len(fds) {
			return -1, res, fmt.Errorf("loadcheck: instruction %d refers to map %d, but the spec has %d maps", i, idx, len(fds))
		}
		// The map index sits in the low half, the value offset of a
		// map-value load in the high half of the 64-bit immediate.
		ins.Imm = int32(fds[idx])
		ins.Imm64 = ins.Imm64&^0xffffffff | uint64(uint32(fds[idx]))
		insns[i] = ins
	}
	code, err := ebpf.Encode(insns, binary.NativeEndian)
	if err != nil {
		return -1, res, fmt.Errorf("loadcheck: %w", err)
	}

	license := spec.License
	if license == "" {
		license = "GPL"
	}
	lic := append([]byte(license), 0)
	var insnPtr uint64
	if len(code) > 0 {
		insnPtr = uint64(uintptr(unsafe.Pointer(&code[0])))
	}
	attr := bpfProgLoadAttr{
		ProgType:           uint32(spec.Type),
		InsnCnt:            uint32(len(code) / ebpf.SlotSize),
		Insns:              insnPtr,
		License:            uint64(uintptr(unsafe.Pointer(&lic[0]))),
		KernVersion:        spec.KernelVersion,
		ProgFlags:          spec.Flags,
		ExpectedAttachType: spec.AttachType,
		AttachBTFID:        spec.AttachBTFID,
	}
	copy(attr.ProgName[:len(attr.ProgName)-1], spec.Name)
	if attr.KernVersion == 0 && spec.Type == ProgKprobe {
		_, _, attr.KernVersion = release()
	}

	var funcInfo, lineInfo []byte
	if btfFD >= 0 {
		attr.ProgBTFFD = uint32(btfFD)
		if len(spec.FuncInfo) > 0 {
			funcInfo = encodeInfo(len(spec.FuncInfo), func(b []byte, i int) {
				f := spec.FuncInfo[i]
				binary.NativeEndian.PutUint32(b, f.InsnOff)
				binary.NativeEndian.PutUint32(b[4:], f.TypeID)
			}, 8)
			attr.FuncInfoRecSize, attr.FuncInfoCnt = 8, uint32(len(spec.FuncInfo))
			attr.FuncInfo = uint64(uintptr(unsafe.Pointer(&funcInfo[0])))
		}
		if len(spec.LineInfo) > 0 {
			lineInfo = encodeInfo(len(spec.LineInfo), func(b []byte, i int) {
				l := spec.LineInfo[i]
				binary.NativeEndian.PutUint32(b, l.InsnOff)
				binary.NativeEndian.PutUint32(b[4:], l.FileNameOff)
				binary.NativeEndian.PutUint32(b[8:], l.LineOff)
				binary.NativeEndian.PutUint32(b[12:], l.LineCol)
			}, 16)
			attr.LineInfoRecSize, attr.LineInfoCnt = 16, uint32(len(spec.LineInfo))
			attr.LineInfo = uint64(uintptr(unsafe.Pointer(&lineInfo[0])))
		}
	}

	var fdArray []int32
	if len(spec.FDArray) > 0 {
		fdArray = slices.Clone(spec.FDArray)
		attr.FDArray = uint64(uintptr(unsafe.Pointer(&fdArray[0])))
	}
	pl := progLoader{cfg: cfg, attr: &attr, keep: [][]byte{code, lic, funcInfo, lineInfo}, fds: fdArray}
	fd, errno, log := pl.load()
	// A kernel that does not know func_info (it refuses the longer
	// attribute with E2BIG) or that refuses this BTF without saying why
	// (EINVAL, no log) may still judge the program without it: try again,
	// and report the BTF as dropped when that changes the outcome.
	if errno != 0 && res.BTF == BTFUsed && (errno == syscall.E2BIG || errno == syscall.EINVAL && log == "") {
		first := errno
		attr.ProgBTFFD, attr.FuncInfoRecSize, attr.FuncInfo, attr.FuncInfoCnt = 0, 0, 0, 0
		attr.LineInfoRecSize, attr.LineInfo, attr.LineInfoCnt = 0, 0, 0
		fd2, errno2, log2 := pl.load()
		if errno2 == 0 || errno2 != first || log2 != "" {
			fd, errno, log = fd2, errno2, log2
			res.BTF, res.BTFErrno = BTFDropped, first
		}
	}
	res.Log = log
	if errno == 0 {
		res.Loaded = true
		return fd, res, nil
	}
	switch errno {
	case syscall.ENOSYS:
		return -1, res, fmt.Errorf("%w: bpf(2) is not implemented by this kernel: %w", ErrEBPFUnavailable, errno)
	case syscall.EPERM:
		return -1, res, fmt.Errorf("%w: %s: %w", ErrEBPFUnavailable, privilegeHint(), errno)
	}
	res.Errno = errno
	res.Errors = ParseLog(res.Log)
	return -1, res, nil
}

// encodeInfo packs n records of size bytes, filled in by put.
func encodeInfo(n int, put func(b []byte, i int), size int) []byte {
	b := make([]byte, n*size)
	for i := range n {
		put(b[i*size:], i)
	}
	return b
}

// loadBTF hands a BTF blob to the kernel and returns its file descriptor.
func loadBTF(blob []byte) (fd int, errno syscall.Errno, log string) {
	attr := bpfBTFLoadAttr{BTF: uint64(uintptr(unsafe.Pointer(&blob[0]))), BTFSize: uint32(len(blob))}
	fd, errno = bpfSyscall(unix.BPF_BTF_LOAD, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	runtime.KeepAlive(blob)
	if errno == 0 {
		return fd, 0, ""
	}
	// The kernel logs every type it checks: ask for the log only to explain
	// a refusal.
	logBuf := make([]byte, 1<<20)
	attr.LogBuf, attr.LogSize, attr.LogLevel = uint64(uintptr(unsafe.Pointer(&logBuf[0]))), uint32(len(logBuf)), 1
	if fd, e := bpfSyscall(unix.BPF_BTF_LOAD, unsafe.Pointer(&attr), unsafe.Sizeof(attr)); e == 0 {
		return fd, 0, ""
	}
	runtime.KeepAlive(blob)
	runtime.KeepAlive(logBuf)
	return -1, errno, cString(logBuf)
}

// progLoader runs BPF_PROG_LOAD with the log buffer growing on ENOSPC and
// the retries for EAGAIN.
type progLoader struct {
	cfg  config
	attr *bpfProgLoadAttr
	keep [][]byte // memory the attribute points to
	fds  []int32  // the fd_array the attribute points to
}

func (l *progLoader) load() (fd int, errno syscall.Errno, log string) {
	size := l.cfg.logSize
	for tries := 0; ; {
		var logBuf []byte
		l.attr.LogLevel, l.attr.LogSize, l.attr.LogBuf = 0, 0, 0
		if l.cfg.logLevel > 0 {
			logBuf = make([]byte, size)
			l.attr.LogLevel = uint32(l.cfg.logLevel)
			l.attr.LogSize = uint32(len(logBuf))
			l.attr.LogBuf = uint64(uintptr(unsafe.Pointer(&logBuf[0])))
		}
		fd, errno = bpfSyscall(unix.BPF_PROG_LOAD, unsafe.Pointer(l.attr), unsafe.Sizeof(*l.attr))
		runtime.KeepAlive(l.keep)
		runtime.KeepAlive(l.fds)
		runtime.KeepAlive(logBuf)
		log = cString(logBuf)
		switch {
		case errno == 0:
			return fd, 0, log
		case errno == syscall.EAGAIN && tries < maxAgain:
			// EAGAIN is transient: the kernel could not get a resource
			// it needed (an id, memory) at that moment.
			tries++
			time.Sleep(time.Duration(tries) * 10 * time.Millisecond)
		case errno == syscall.ENOSPC && l.cfg.logLevel > 0 && size < l.cfg.logMax:
			size = min(size*4, l.cfg.logMax)
		default:
			return -1, errno, log
		}
	}
}

// Close closes the program and its maps. It is safe to call twice.
func (p *Program) Close() error {
	if p == nil || p.fd < 0 {
		return nil
	}
	err := unix.Close(p.fd)
	p.fd = -1
	for _, fd := range p.maps {
		_ = unix.Close(fd)
	}
	p.maps = nil
	return err
}

// UpdateMap stores value under key in map i of [ProgramSpec.Maps], with
// BPF_ANY. The sizes must be those of the map; per-CPU maps need a value for
// every possible CPU, each rounded up to 8 bytes.
func (p *Program) UpdateMap(i int, key, value []byte) error {
	if p.fd < 0 {
		return errors.New("loadcheck: program is closed")
	}
	if i < 0 || i >= len(p.maps) {
		return fmt.Errorf("loadcheck: map %d: the program has %d maps", i, len(p.maps))
	}
	if len(key) == 0 || len(value) == 0 {
		return errors.New("loadcheck: empty key or value")
	}
	attr := bpfMapElemAttr{
		MapFD: uint32(p.maps[i]),
		Key:   uint64(uintptr(unsafe.Pointer(&key[0]))),
		Value: uint64(uintptr(unsafe.Pointer(&value[0]))),
	}
	_, errno := bpfSyscall(unix.BPF_MAP_UPDATE_ELEM, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	runtime.KeepAlive(key)
	runtime.KeepAlive(value)
	if errno != 0 {
		return fmt.Errorf("loadcheck: BPF_MAP_UPDATE_ELEM on map %d: %w", i, errno)
	}
	return nil
}

// TestRun runs the program once per repetition on data, with
// BPF_PROG_TEST_RUN, and returns the program's return value (r0). Program
// types that the kernel cannot run this way, and kernels that predate the
// command for the type, fail with an error that wraps the errno
// (EOPNOTSUPP or EINVAL, depending on the release); the verdict of the load
// still holds. A repeat below 1 is 1. The program runs on this machine, with
// the side effects of what it does to its maps. See [Program.TestRunWith]
// for a context and the other knobs.
func (p *Program) TestRun(data []byte, repeat int) (retval uint32, err error) {
	return p.TestRunWith(TestRunOptions{Data: data, Repeat: max(repeat, 1)})
}

// TestRunWith is [Program.TestRun] with every field of the attribute that
// the kernel's test_loader uses: data in and out, a context and the
// repetition count, which is sent as given.
func (p *Program) TestRunWith(opts TestRunOptions) (retval uint32, err error) {
	if p.fd < 0 {
		return 0, errors.New("loadcheck: program is closed")
	}
	attr := bpfTestRunAttr{ProgFD: uint32(p.fd), Repeat: uint32(max(opts.Repeat, 0))}
	var out []byte
	if len(opts.Data) > 0 {
		attr.DataSizeIn = uint32(len(opts.Data))
		attr.DataIn = uint64(uintptr(unsafe.Pointer(&opts.Data[0])))
	}
	if opts.DataOutSize > 0 {
		out = make([]byte, opts.DataOutSize)
		attr.DataSizeOut = uint32(len(out))
		attr.DataOut = uint64(uintptr(unsafe.Pointer(&out[0])))
	}
	if len(opts.Ctx) > 0 {
		attr.CtxSizeIn = uint32(len(opts.Ctx))
		attr.CtxIn = uint64(uintptr(unsafe.Pointer(&opts.Ctx[0])))
	}
	errno := testRunUninterrupted(&attr)
	runtime.KeepAlive(opts.Data)
	runtime.KeepAlive(opts.Ctx)
	runtime.KeepAlive(out)
	if errno != 0 {
		return 0, fmt.Errorf("loadcheck: BPF_PROG_TEST_RUN: %w", errno)
	}
	return attr.Retval, nil
}

// testRunUninterrupted is BPF_PROG_TEST_RUN with the signals of the thread
// blocked. The Go runtime signals its threads to preempt them, and a pending
// signal makes the call fail with EINTR although the program may have run, so
// trying again could run it twice.
func testRunUninterrupted(attr *bpfTestRunAttr) syscall.Errno {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var all, old unix.Sigset_t
	for i := range all.Val {
		all.Val[i] = ^all.Val[i]
	}
	if err := unix.PthreadSigmask(unix.SIG_BLOCK, &all, &old); err == nil {
		defer func() { _ = unix.PthreadSigmask(unix.SIG_SETMASK, &old, nil) }()
	}
	_, errno := bpfSyscall(unix.BPF_PROG_TEST_RUN, unsafe.Pointer(attr), unsafe.Sizeof(*attr))
	return errno
}

func mapError(i int, m MapSpec, errno syscall.Errno) error {
	if errno == syscall.ENOSYS || errno == syscall.EPERM {
		return fmt.Errorf("%w: creating map %d (%v): %s: %w", ErrEBPFUnavailable, i, m.Type, privilegeHint(), errno)
	}
	return &MapError{Index: i, Spec: m, Errno: errno}
}

func cString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// Capability numbers (linux/capability.h).
const (
	capSysAdmin = 21
	capBPF      = 39
)

// effectiveCaps returns the effective capability set of the process.
func effectiveCaps() (uint64, bool) {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0, false
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "CapEff:"); ok {
			c, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			return c, err == nil
		}
	}
	return 0, false
}

// privilegeHint explains why bpf(2) may have said EPERM.
func privilegeHint() string {
	var parts []string
	if caps, ok := effectiveCaps(); ok {
		switch {
		case caps&(1<<capBPF) != 0 && caps&(1<<capSysAdmin) == 0:
			parts = append(parts, "CAP_BPF is held, but loading most program types also needs CAP_PERFMON or CAP_NET_ADMIN (Linux 5.8+)")
		case caps&(1<<capBPF|1<<capSysAdmin) == 0:
			parts = append(parts, "the process has neither CAP_BPF nor CAP_SYS_ADMIN (run as root, or grant CAP_BPF, CAP_PERFMON and CAP_NET_ADMIN)")
		}
	}
	if b, err := os.ReadFile("/proc/sys/kernel/unprivileged_bpf_disabled"); err == nil {
		if v := strings.TrimSpace(string(b)); v != "0" {
			parts = append(parts, "kernel.unprivileged_bpf_disabled="+v+" forbids bpf(2) without privilege")
		}
	}
	if len(parts) == 0 {
		parts = append(parts, "permission denied; check capabilities, RLIMIT_MEMLOCK (Linux before 5.11), seccomp and LSM policy")
	}
	return strings.Join(parts, "; ")
}

// LoadSocketFilter attaches the classic program prog to a fresh socket with
// SO_ATTACH_FILTER and reports whether the kernel accepted it. The socket is
// closed right away, so nothing is filtered afterwards. Rejection is
// Result{Loaded: false} with the errno (usually EINVAL); there is no log.
//
// Programs of more than 65535 instructions cannot be expressed in a
// sock_fprog and fail with an error. A program of the maximum length
// (4096) can be refused with ENOMEM, as the filter is charged to the
// socket's option memory (net.core.optmem_max).
func LoadSocketFilter(prog []cbpf.RawInstruction) (Result, error) {
	res := newResult()
	if len(prog) > 0xffff {
		return res, fmt.Errorf("loadcheck: %d instructions do not fit a sock_fprog", len(prog))
	}
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return res, fmt.Errorf("loadcheck: socket: %w", err)
	}
	defer func() { _ = unix.Close(fd) }()
	filters := make([]unix.SockFilter, len(prog))
	for i, ins := range prog {
		filters[i] = unix.SockFilter{Code: ins.Op, Jt: ins.Jt, Jf: ins.Jf, K: ins.K}
	}
	fprog := unix.SockFprog{Len: uint16(len(prog))}
	if len(filters) > 0 {
		fprog.Filter = &filters[0]
	}
	err = unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &fprog)
	runtime.KeepAlive(filters)
	if err == nil {
		res.Loaded = true
		return res, nil
	}
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return res, fmt.Errorf("loadcheck: SO_ATTACH_FILTER: %w", err)
	}
	res.Errno = errno
	return res, nil
}
