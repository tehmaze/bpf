package verifier

import "github.com/tehmaze/bpf/ebpf"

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

	// PtrToTPBuffer points into the writable buffer of a tracepoint, which
	// a raw_tracepoint_writable program finds in args[0]. Its size is known
	// only when the program is attached.
	PtrToTPBuffer

	// PtrToFlowKeys points to the struct bpf_flow_keys a flow dissector
	// fills, from __sk_buff.flow_keys.
	PtrToFlowKeys

	// PtrToSockCommon points to the part of a socket that every kind of
	// socket has, read as struct bpf_sock; PtrToSockCommonOrNull before
	// its null check, as __sk_buff.sk loads it.
	PtrToSockCommon
	PtrToSockCommonOrNull

	// PtrToSocket points to a full socket, read as struct bpf_sock;
	// PtrToSocketOrNull before its null check.
	PtrToSocket
	PtrToSocketOrNull

	// PtrToTCPSock points to a TCP socket, read as struct bpf_tcp_sock;
	// PtrToTCPSockOrNull before its null check.
	PtrToTCPSock
	PtrToTCPSockOrNull

	// PtrToInsn is an entry of a jump table, which gotox jumps to. A
	// 64-bit load from the value of a [maps.TypeInsnArray] map yields it.
	PtrToInsn
)

// HelperTable looks up helper prototypes by helper ID.
type HelperTable interface {
	Helper(id int32) (ebpf.HelperProto, bool)
}
