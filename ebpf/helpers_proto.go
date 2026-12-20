package ebpf

// ArgKind is the kind of value a helper takes in one argument register, as
// the kernel's verifier checks it (the ARG_* argument types).
type ArgKind uint8

// Argument kinds.
const (
	// ArgNone marks an unused argument register.
	ArgNone ArgKind = iota

	// ArgAnything is any initialised value (ARG_ANYTHING).
	ArgAnything

	// ArgConstMapPtr is a map handle loaded with LD_IMM64 (ARG_CONST_MAP_PTR).
	ArgConstMapPtr

	// ArgPtrToMapKey points to readable memory of the map's key size
	// (ARG_PTR_TO_MAP_KEY); the map is the argument of kind ArgConstMapPtr.
	ArgPtrToMapKey

	// ArgPtrToMapValue points to readable memory of the map's value size
	// (ARG_PTR_TO_MAP_VALUE).
	ArgPtrToMapValue

	// ArgPtrToUninitMapValue points to writable memory of the map's value
	// size that the helper fills (queue and stack pop and peek).
	ArgPtrToUninitMapValue

	// ArgPtrToMem points to readable memory whose size is the next
	// argument (ARG_PTR_TO_MEM).
	ArgPtrToMem

	// ArgPtrToMemOrNull is ArgPtrToMem or NULL with a zero size.
	ArgPtrToMemOrNull

	// ArgPtrToUninitMem points to writable memory whose size is the next
	// argument and that the helper fills (ARG_PTR_TO_UNINIT_MEM).
	ArgPtrToUninitMem

	// ArgConstSize is the size of the preceding memory argument, a known
	// value above zero (ARG_CONST_SIZE).
	ArgConstSize

	// ArgConstSizeOrZero is ArgConstSize that may be zero.
	ArgConstSizeOrZero

	// ArgConstAllocSizeOrZero is a size the helper allocates, known at
	// load time (bpf_ringbuf_reserve).
	ArgConstAllocSizeOrZero

	// ArgPtrToCtx is the program's context pointer (ARG_PTR_TO_CTX).
	ArgPtrToCtx

	// ArgPtrToStack points to the program's stack.
	ArgPtrToStack

	// ArgPtrToFunc is a subprogram address loaded with LD_IMM64 from
	// PseudoFunc (ARG_PTR_TO_FUNC).
	ArgPtrToFunc

	// ArgPtrToStackOrNull is a callback context: a stack pointer or NULL.
	ArgPtrToStackOrNull

	// ArgPtrToConstStr points to a NUL-terminated string in a read-only
	// map value (ARG_PTR_TO_CONST_STR).
	ArgPtrToConstStr

	// ArgPtrToAllocMem is memory returned by bpf_ringbuf_reserve
	// (ARG_PTR_TO_ALLOC_MEM, released by submit or discard).
	ArgPtrToAllocMem

	// ArgPtrToLong and ArgPtrToInt point to writable 8- and 4-byte memory
	// that the helper fills.
	ArgPtrToLong
	ArgPtrToInt

	// ArgPtrToBTFID is a pointer to a kernel object of a BTF type
	// (ARG_PTR_TO_BTF_ID), for example a task_struct.
	ArgPtrToBTFID

	// ArgPtrToMapValueOrNull is ArgPtrToMapValue or NULL
	// (ARG_PTR_TO_MAP_VALUE_OR_NULL), the initial value of
	// bpf_task_storage_get.
	ArgPtrToMapValueOrNull
)

// RetKind is the kind of value a helper returns in r0 (the RET_* types).
type RetKind uint8

// Return kinds.
const (
	// RetInteger is a number (RET_INTEGER).
	RetInteger RetKind = iota

	// RetVoid leaves r0 unknown (RET_VOID).
	RetVoid

	// RetPtrToMapValueOrNull is a pointer to a value of the map argument,
	// or NULL (RET_PTR_TO_MAP_VALUE_OR_NULL).
	RetPtrToMapValueOrNull

	// RetPtrToAllocMemOrNull is newly reserved memory of the size argument,
	// or NULL (bpf_ringbuf_reserve).
	RetPtrToAllocMemOrNull

	// RetPtrToBTFIDOrNull and RetPtrToBTFID are pointers to kernel objects
	// of a BTF type (bpf_get_current_task_btf).
	RetPtrToBTFIDOrNull
	RetPtrToBTFID

	// RetPtrToSocketOrNull is a socket pointer or NULL (bpf_sk_lookup_tcp).
	RetPtrToSocketOrNull
)

// HelperProto is the prototype of a helper: what its arguments must be and
// what it returns. The verifier checks calls against it; the interpreter's
// helpers rely on the checks having been made only where it says so.
type HelperProto struct {
	// ID is the helper ID (enum bpf_func_id), Name its name without the
	// bpf_ prefix, as in [github.com/tehmaze/bpf/internal/since].
	ID   int32
	Name string

	// Ret is the kind of r0 after the call; Args the kinds of r1 to r5.
	Ret  RetKind
	Args [5]ArgKind

	// GPLOnly is set for helpers that only GPL-compatible programs may call.
	GPLOnly bool

	// Releases is the argument (1 to 5) whose reference the helper
	// releases, as bpf_ringbuf_submit does; zero for none.
	Releases int
}

// HelperPrototype returns the prototype of helper id, and false for a helper
// this package has no prototype for.
func HelperPrototype(id int32) (HelperProto, bool) {
	p, ok := helperProtos[id]
	return p, ok
}

// helperProtos are the prototypes by ID. The helpers_*.go files add theirs
// with addProtos from init.
var helperProtos = map[int32]HelperProto{}

func addProtos(ps ...HelperProto) {
	for _, p := range ps {
		helperProtos[p.ID] = p
	}
}

func init() {
	addProtos(
		HelperProto{ID: HelperMapLookupElem, Name: "map_lookup_elem", Ret: RetPtrToMapValueOrNull, Args: [5]ArgKind{ArgConstMapPtr, ArgPtrToMapKey}},
		HelperProto{ID: HelperMapUpdateElem, Name: "map_update_elem", Args: [5]ArgKind{ArgConstMapPtr, ArgPtrToMapKey, ArgPtrToMapValue, ArgAnything}},
		HelperProto{ID: HelperMapDeleteElem, Name: "map_delete_elem", Args: [5]ArgKind{ArgConstMapPtr, ArgPtrToMapKey}},
		HelperProto{ID: HelperKtimeGetNS, Name: "ktime_get_ns"},
		HelperProto{ID: HelperTracePrintk, Name: "trace_printk", GPLOnly: true, Args: [5]ArgKind{ArgPtrToMem, ArgConstSize}},
		HelperProto{ID: HelperGetPrandomU32, Name: "get_prandom_u32"},
		HelperProto{ID: HelperGetSMPProcessorID, Name: "get_smp_processor_id"},
		HelperProto{ID: HelperTailCall, Name: "tail_call", Ret: RetVoid, Args: [5]ArgKind{ArgPtrToCtx, ArgConstMapPtr, ArgAnything}},
		HelperProto{ID: HelperGetCurrentPidTgid, Name: "get_current_pid_tgid"},
		HelperProto{ID: HelperForEachMapElem, Name: "for_each_map_elem", Args: [5]ArgKind{ArgConstMapPtr, ArgPtrToFunc, ArgPtrToStackOrNull, ArgAnything}},
		HelperProto{ID: HelperLoop, Name: "loop", Args: [5]ArgKind{ArgAnything, ArgPtrToFunc, ArgPtrToStackOrNull, ArgAnything}},
	)
}
