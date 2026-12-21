package loadcheck

import (
	"errors"
	"fmt"
	"syscall"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// Errors reported by the package. Use [errors.Is] to test for them.
var (
	// ErrUnsupportedOS is returned on every operating system but Linux.
	ErrUnsupportedOS = errors.New("loadcheck: unsupported operating system (Linux only)")

	// ErrEBPFUnavailable is wrapped by the errors of the harness when the
	// kernel does not let this process load eBPF programs: no privilege,
	// bpf(2) disabled or not built in. See [Available].
	ErrEBPFUnavailable = errors.New("loadcheck: eBPF is not available")

	// ErrSeccompUnavailable is wrapped when the kernel does not let this
	// process install seccomp filters. See [Available].
	ErrSeccompUnavailable = errors.New("loadcheck: seccomp is not available")
)

// Result is the kernel's verdict on one program.
type Result struct {
	// Loaded reports that the kernel accepted the program.
	Loaded bool

	// Kernel is the running kernel's release (major and minor, from uname).
	Kernel bpf.KernelVersion

	// Release is the full uname release string, for example
	// "6.1.0-18-amd64".
	Release string

	// Errno is the error the kernel gave when it rejected the program, and
	// zero when it loaded.
	Errno syscall.Errno

	// Log is the full verifier log of an eBPF program, and the empty string
	// for classic programs, which have no log.
	Log string

	// BTF says what became of ProgramSpec.BTF: [BTFUsed] when the kernel
	// took it and the program was loaded with it, [BTFDropped] when the
	// kernel refused the BTF or the func_info and the program was loaded
	// (or refused) without it, in which case BTFErrno is the first refusal.
	// It is empty when the spec had no BTF.
	BTF      string
	BTFErrno syscall.Errno

	// BTFLog is the kernel's log of the refusal of the BTF itself.
	BTFLog string

	// MapBTFDropped are the indices in ProgramSpec.Maps of the maps that
	// the kernel would not create with their BTF types, and that were
	// created without them, as libbpf retries.
	MapBTFDropped []int

	// Errors is Log parsed by [ParseLog], on a rejection. It is best effort.
	Errors []LogError
}

// Values of [Result.BTF].
const (
	// BTFUsed: the kernel accepted the BTF and the func_info.
	BTFUsed = "used"

	// BTFDropped: the kernel could not take the BTF (a kind it does not
	// know, no func_info support), and the program was judged without it.
	// The verdict may differ from a loader with BTF: a rejection such as
	// "LD_ABS is not allowed in subprogs without BTF" is then about the
	// missing BTF.
	BTFDropped = "dropped"
)

// FuncInfo ties a function of the program to its BTF type, as
// struct bpf_func_info does.
type FuncInfo struct {
	// InsnOff is the index of the function's first instruction, counted in
	// 8-byte slots from the start of the program (an LD_IMM64 takes two).
	InsnOff uint32

	// TypeID is the id of the BTF FUNC type of the function.
	TypeID uint32
}

// LineInfo ties an instruction to a source line, as struct bpf_line_info
// does. The offsets are into the string table of the BTF.
type LineInfo struct {
	InsnOff     uint32
	FileNameOff uint32
	LineOff     uint32
	LineCol     uint32
}

// LogError is one error found in a verifier log.
type LogError struct {
	// PC is the index of the failing instruction, counted in 8-byte slots
	// as the verifier counts (an LD_IMM64 takes two), or -1 when the
	// message does not say. See [SlotIndex] to map it back to a
	// []ebpf.Instruction index.
	PC int

	// Message is the verifier's complaint, for example "R0 !read_ok".
	Message string
}

func (e LogError) String() string {
	if e.PC < 0 {
		return e.Message
	}
	return fmt.Sprintf("insn %d: %s", e.PC, e.Message)
}

// ProgType is an eBPF program type, using the BPF_PROG_TYPE_* numbering of
// include/uapi/linux/bpf.h. It is [progs.Type], which the kernel package
// and the ebpf package share.
type ProgType = progs.Type

// Program types. They are the [progs.Type] constants, under the names that
// this package has always used.
const (
	ProgUnspec                = progs.TypeUnspec
	ProgSocketFilter          = progs.TypeSocketFilter
	ProgKprobe                = progs.TypeKprobe
	ProgSchedCLS              = progs.TypeSchedCLS
	ProgSchedACT              = progs.TypeSchedACT
	ProgTracepoint            = progs.TypeTracepoint
	ProgXDP                   = progs.TypeXDP
	ProgPerfEvent             = progs.TypePerfEvent
	ProgCgroupSKB             = progs.TypeCgroupSKB
	ProgCgroupSock            = progs.TypeCgroupSock
	ProgLWTIn                 = progs.TypeLWTIn
	ProgLWTOut                = progs.TypeLWTOut
	ProgLWTXmit               = progs.TypeLWTXmit
	ProgSockOps               = progs.TypeSockOps
	ProgSKSKB                 = progs.TypeSKSKB
	ProgCgroupDevice          = progs.TypeCgroupDevice
	ProgSKMsg                 = progs.TypeSKMsg
	ProgRawTracepoint         = progs.TypeRawTracepoint
	ProgCgroupSockAddr        = progs.TypeCgroupSockAddr
	ProgLWTSeg6Local          = progs.TypeLWTSeg6Local
	ProgLircMode2             = progs.TypeLircMode2
	ProgSKReuseport           = progs.TypeSKReuseport
	ProgFlowDissector         = progs.TypeFlowDissector
	ProgCgroupSysctl          = progs.TypeCgroupSysctl
	ProgRawTracepointWritable = progs.TypeRawTracepointWritable
	ProgCgroupSockopt         = progs.TypeCgroupSockopt
	ProgTracing               = progs.TypeTracing
	ProgStructOps             = progs.TypeStructOps
	ProgExt                   = progs.TypeExt
	ProgLSM                   = progs.TypeLSM
	ProgSKLookup              = progs.TypeSKLookup
	ProgSyscall               = progs.TypeSyscall
	ProgNetfilter             = progs.TypeNetfilter
)

// ProgramSpec describes an eBPF program to load.
type ProgramSpec struct {
	// Type is the program type.
	Type ProgType

	// AttachType is the expected attach type (BPF_CGROUP_*, ...), for the
	// types that need one. Zero means none.
	AttachType uint32

	// Name is the program's name, as seen in the kernel's lists. Kernels
	// keep the first 15 bytes; kernels before 4.15 ignore it.
	Name string

	// Flags are the BPF_F_* flags of the load (BPF_F_STRICT_ALIGNMENT,
	// BPF_F_TEST_RND_HI32, BPF_F_SLEEPABLE, ...). A flag that the kernel
	// does not know is a rejection with EINVAL.
	Flags uint32

	// License is the license string. The default is "GPL".
	License string

	// BTF is the BTF blob (the contents of a .BTF section: header, types,
	// strings) that FuncInfo and LineInfo refer to. [LoadProgram] loads it
	// with BPF_BTF_LOAD and passes it, with the func_info and line_info, to
	// BPF_PROG_LOAD. A kernel that refuses either (older kernels do not
	// know every BTF kind, nor func_info before 5.0) is not an error: the
	// program is loaded without BTF and [Result.BTF] says so.
	BTF      []byte
	FuncInfo []FuncInfo
	LineInfo []LineInfo

	// Instructions is the program. Map loads (ebpf.LdMapFD, ebpf.LdMapValue)
	// name an entry of Maps by index; LoadEBPF replaces the index by the
	// file descriptor of the map it created, in a copy of the program.
	Instructions []ebpf.Instruction

	// Maps are created before the program is loaded, and closed after it.
	Maps []MapSpec

	// AttachBTFID is the vmlinux BTF type id of the kernel function (the
	// FUNC) that a tracing program (fentry, fexit, fmod_ret) or an LSM
	// program targets; see [VmlinuxFuncID]. Zero means none. Kernels
	// before 5.5 do not know the field.
	AttachBTFID uint32

	// FDArray is sent as the fd_array of BPF_PROG_LOAD: a kfunc call with
	// a non-zero offset N calls a kfunc of the module whose BTF file
	// descriptor is FDArray[N] (see [ModuleBTF]); entry 0 is not read.
	// Kernels before 5.13 do not know the field.
	FDArray []int32

	// KernelVersion is the kern_version field, which kernels before 5.0
	// compare with their own release for kprobe programs. When it is zero
	// and Type is [ProgKprobe], the running kernel's release is used.
	KernelVersion uint32
}

// MapSpec describes a map that [ProgramSpec] programs refer to.
type MapSpec struct {
	// Name is the map's name, which the verifier prints in its log
	// ("map=name"). Kernels keep the first 15 bytes; kernels before 4.15
	// ignore it.
	Name string

	Type       maps.Type
	KeySize    uint32
	ValueSize  uint32
	MaxEntries uint32
	Flags      uint32

	// MapExtra is the map_extra attribute (arenas, bloom filters), which
	// kernels before 5.16 do not have.
	MapExtra uint64

	// Inner is the template of the maps inside a map of maps: a map of this
	// shape is created first and its descriptor given as inner_map_fd.
	Inner *MapSpec

	// BTFKey and BTFValue are the BTF types of the key and the value in
	// ProgramSpec.BTF, 0 for none. When BTFValue is set and the kernel takes
	// the BTF, the map is created with them (btf_fd, btf_key_type_id,
	// btf_value_type_id), as libbpf creates a map: the verifier needs them
	// to allow a value with a bpf_spin_lock, bpf_timer or kptr. A global
	// data map has its DATASEC as the value and no key. They are ignored
	// for the inner template of a map of maps.
	BTFKey, BTFValue uint32

	// Init is stored under key 0 once the map is created, the way libbpf
	// fills the map of a global data section. Freeze then freezes the map
	// (BPF_MAP_FREEZE), as for .rodata, before the program is loaded, so
	// that the verifier sees the contents.
	Init   []byte
	Freeze bool

	// Elems are the values of the keys 0, 1, ... of an array-like map (key
	// size 4), stored after Init and before the freezing: the entries of a
	// jump table (BPF_MAP_TYPE_INSN_ARRAY).
	Elems [][]byte

	// Slots fill the map once the program is loaded: the programs of a
	// program array (tail call targets) and the maps of a map of maps.
	Slots []MapSlot
}

// MapSlot is an entry that [LoadProgram] puts into a map after it loaded the
// program: a program for a program array, or a map for a map of maps.
type MapSlot struct {
	// Index is the key.
	Index uint32

	// Program is loaded with the options of the main program, in its own
	// maps, and put into the entry; the descriptor is closed again. nil
	// when Map is used.
	Program *ProgramSpec

	// Map is the index in [ProgramSpec.Maps] of the map to put in the
	// entry, used when Program is nil.
	Map int
}

// SlotError is the error of [LoadProgram] when a [MapSlot] cannot be filled:
// the program of the slot does not load or the kernel refuses the entry.
type SlotError struct {
	// Map and Index say which entry of which map.
	Map   int
	Index uint32

	// Err is the cause: for a program that the kernel rejected, an error
	// that says so (Errno and log in the text).
	Err error
}

func (e *SlotError) Error() string {
	return fmt.Sprintf("loadcheck: filling entry %d of map %d: %v", e.Index, e.Map, e.Err)
}

// Unwrap returns the cause.
func (e *SlotError) Unwrap() error { return e.Err }

// MapError is the error of [LoadEBPF] and [LoadProgram] when the kernel
// refuses to create one of the maps of the spec, for instance because it does
// not know the map type. Use [errors.As] to find it. A kernel that refuses
// bpf(2) altogether is not a MapError but wraps [ErrEBPFUnavailable].
type MapError struct {
	// Index is the position of the map in [ProgramSpec.Maps].
	Index int

	// Spec is the map that could not be created.
	Spec MapSpec

	// Errno is the kernel's answer.
	Errno syscall.Errno
}

func (e *MapError) Error() string {
	return fmt.Sprintf("loadcheck: creating map %d (%v, key %d, value %d, %d entries): %v",
		e.Index, e.Spec.Type, e.Spec.KeySize, e.Spec.ValueSize, e.Spec.MaxEntries, e.Errno)
}

// Unwrap returns the errno.
func (e *MapError) Unwrap() error { return e.Errno }

// Program is a loaded eBPF program that is kept open, with its maps, so that
// it can be run. Close it when done. See [LoadProgram].
type Program struct {
	fd   int
	maps []int
}

// TestRunOptions describes one BPF_PROG_TEST_RUN. The zero value is what the
// kernel's test_loader sends for a program of type syscall: nothing in, no
// repetition.
type TestRunOptions struct {
	// Data is the packet or context data in (data_in).
	Data []byte

	// DataOutSize is the size of the buffer for data out. The data itself
	// is discarded.
	DataOutSize int

	// Ctx is the context in (ctx_in), for instance a struct __sk_buff with
	// only data_end set to make an skb non-linear. nil for none.
	Ctx []byte

	// Repeat is the number of repetitions, sent as is: program types of
	// type syscall want 0, the others at least 1.
	Repeat int
}

// Option tunes [LoadEBPF].
type Option func(*config)

type config struct {
	logLevel int
	logSize  int
	logMax   int
}

// WithLogLevel sets the verifier log level: 1 (the default) logs errors and
// statistics, 2 also logs the register state at every instruction, 0 asks
// for no log at all. Bit 4 (BPF_LOG_STATS) asks for the statistics line only
// and is refused by kernels that predate it. Other values are clamped to
// 0..7.
func WithLogLevel(level int) Option {
	return func(c *config) { c.logLevel = max(0, min(level, 7)) }
}

// WithLogBuffer sets the initial and the maximum size of the log buffer in
// bytes. When the kernel runs out of room (ENOSPC) the buffer is made four
// times larger until the maximum is reached. The defaults are 64 KiB and
// 128 MiB. Sizes below 128 bytes, which kernels refuse, are raised to 128.
func WithLogBuffer(initial, maximum int) Option {
	return func(c *config) {
		c.logSize = max(initial, 1)
		c.logMax = max(maximum, c.logSize)
	}
}
