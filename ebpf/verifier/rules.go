package verifier

// ValueType is the type of a register or stack value as the verifier tracks
// it. The names follow the kernel's log ("scalar", "ctx", "fp", ...).
type ValueType uint8

// Value types.
const (
	// NotInit is a register or slot that holds nothing readable.
	NotInit ValueType = iota

	// Scalar is a number, with known bits and bounds.
	Scalar

	// PtrToCtx points into the program context.
	PtrToCtx

	// PtrToStack points into the stack frame (the kernel's "fp").
	PtrToStack

	// ConstPtrToMap is a map, as an LD_IMM64 of a map loads it.
	ConstPtrToMap

	// PtrToMapValue points into a map value.
	PtrToMapValue

	// PtrToMapValueOrNull is a map lookup result before its null check.
	PtrToMapValueOrNull

	// PtrToMapKey points to a map key, as callbacks receive it.
	PtrToMapKey

	// PtrToPacketMeta, PtrToPacket and PtrToPacketEnd point into or to the
	// end of the packet data.
	PtrToPacketMeta
	PtrToPacket
	PtrToPacketEnd

	// PtrToMem points to memory of a known size, such as a ring buffer
	// reservation; PtrToMemOrNull before its null check.
	PtrToMem
	PtrToMemOrNull

	// PtrToBTFID points to a kernel object of a BTF type;
	// PtrToBTFIDOrNull before its null check.
	PtrToBTFID
	PtrToBTFIDOrNull

	// PtrToFunc is the address of a subprogram, a callback argument.
	PtrToFunc
)

// CtxAccess is what a context access yields.
type CtxAccess struct {
	// Type is the type of the loaded value: Scalar, or a pointer such as
	// PtrToPacket for __sk_buff.data.
	Type ValueType

	// Size is the size of the field the kernel converts the access to.
	Size int
}

// ContextRules describes the context of one program type. The package has
// rules for common program types; [WithContextRules] supplies others.
type ContextRules interface {
	// Access checks a load (write false) or store of size bytes at off and
	// reports what it yields. ok is false for an access the kernel
	// refuses.
	Access(off, size int, write bool) (a CtxAccess, ok bool)

	// Size is the size of the context in bytes.
	Size() int
}

// ArgType is what a helper expects in one argument register.
type ArgType uint8

// Argument types.
const (
	// ArgDontCare marks an unused argument.
	ArgDontCare ArgType = iota

	// ArgAnything accepts any initialised value.
	ArgAnything

	// ArgConstMapPtr is a map.
	ArgConstMapPtr

	// ArgPtrToMapKey and ArgPtrToMapValue are initialised memory of the
	// map's key or value size.
	ArgPtrToMapKey
	ArgPtrToMapValue

	// ArgPtrToMem is initialised memory whose size is the next argument;
	// ArgPtrToUninitMem may be uninitialised and is written by the helper.
	ArgPtrToMem
	ArgPtrToUninitMem

	// ArgConstSize and ArgConstSizeOrZero are the size of the preceding
	// memory argument.
	ArgConstSize
	ArgConstSizeOrZero

	// ArgPtrToCtx is the program context.
	ArgPtrToCtx

	// ArgPtrToFunc is a callback subprogram.
	ArgPtrToFunc

	// ArgPtrToStack is a pointer into the stack.
	ArgPtrToStack

	// ArgPtrToBTFID is a kernel object pointer.
	ArgPtrToBTFID
)

// RetType is what a helper returns in R0.
type RetType uint8

// Return types.
const (
	// RetInteger is a scalar.
	RetInteger RetType = iota

	// RetVoid leaves R0 uninitialised.
	RetVoid

	// RetPtrToMapValueOrNull is a map lookup result.
	RetPtrToMapValueOrNull

	// RetPtrToMemOrNull is memory of a size given by an argument.
	RetPtrToMemOrNull

	// RetPtrToBTFIDOrNull is a kernel object or null.
	RetPtrToBTFIDOrNull
)

// HelperProto is the prototype of one helper.
type HelperProto struct {
	// Name is the helper's name without the bpf_ prefix.
	Name string

	// Args are the argument types of R1 to R5.
	Args [5]ArgType

	// Ret is the type of the result.
	Ret RetType

	// GPLOnly helpers need a GPL-compatible program.
	GPLOnly bool
}

// HelperTable looks up helper prototypes by helper ID.
type HelperTable interface {
	Helper(id int32) (HelperProto, bool)
}
