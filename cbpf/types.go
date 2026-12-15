package cbpf

import (
	"math"

	xbpf "golang.org/x/net/bpf"
)

// Instruction and related types are aliases of golang.org/x/net/bpf, so
// programs built with either package are interchangeable.
type (
	Instruction    = xbpf.Instruction
	RawInstruction = xbpf.RawInstruction
	Extension      = xbpf.Extension
	Register       = xbpf.Register
	ALUOp          = xbpf.ALUOp
	JumpTest       = xbpf.JumpTest

	ALUOpConstant = xbpf.ALUOpConstant
	ALUOpX        = xbpf.ALUOpX
	Jump          = xbpf.Jump
	JumpIf        = xbpf.JumpIf
	JumpIfX       = xbpf.JumpIfX
	LoadAbsolute  = xbpf.LoadAbsolute
	LoadConstant  = xbpf.LoadConstant
	LoadExtension = xbpf.LoadExtension
	LoadIndirect  = xbpf.LoadIndirect
	LoadMemShift  = xbpf.LoadMemShift
	LoadScratch   = xbpf.LoadScratch
	NegateA       = xbpf.NegateA
	RetA          = xbpf.RetA
	RetConstant   = xbpf.RetConstant
	StoreScratch  = xbpf.StoreScratch
	TAX           = xbpf.TAX
	TXA           = xbpf.TXA
)

// Assemble and Disassemble re-export the x/net/bpf conversions between
// Instruction values and RawInstruction encodings.
var (
	Assemble    = xbpf.Assemble
	Disassemble = xbpf.Disassemble
)

// Verdicts of a packet filter. A socket filter returns the number of bytes
// of the packet to keep: the kernel trims the packet to that length, and
// drops it when the length is 0.
var (
	// Accept ends the program and keeps the whole packet.
	Accept = RetConstant{Val: math.MaxUint32}

	// Drop ends the program and drops the packet.
	Drop = RetConstant{Val: 0}
)

// Registers addressed by load, store and ALU instructions.
const (
	// RegA is the accumulator register.
	RegA = xbpf.RegA

	// RegX is the index register.
	RegX = xbpf.RegX
)

// ALU operations for [ALUOpConstant] and [ALUOpX].
const (
	// ALUOpAdd computes A + operand.
	ALUOpAdd = xbpf.ALUOpAdd

	// ALUOpSub computes A - operand.
	ALUOpSub = xbpf.ALUOpSub

	// ALUOpMul computes A * operand.
	ALUOpMul = xbpf.ALUOpMul

	// ALUOpDiv computes A / operand (unsigned).
	ALUOpDiv = xbpf.ALUOpDiv

	// ALUOpOr computes A | operand.
	ALUOpOr = xbpf.ALUOpOr

	// ALUOpAnd computes A & operand.
	ALUOpAnd = xbpf.ALUOpAnd

	// ALUOpShiftLeft computes A << operand.
	ALUOpShiftLeft = xbpf.ALUOpShiftLeft

	// ALUOpShiftRight computes A >> operand (logical).
	ALUOpShiftRight = xbpf.ALUOpShiftRight

	// ALUOpMod computes A % operand (unsigned).
	ALUOpMod = xbpf.ALUOpMod

	// ALUOpXor computes A ^ operand.
	ALUOpXor = xbpf.ALUOpXor
)

// Conditions for [JumpIf] and [JumpIfX]. All comparisons are unsigned and
// compare A against the operand.
const (
	// JumpEqual jumps if A == operand.
	JumpEqual = xbpf.JumpEqual

	// JumpNotEqual jumps if A != operand.
	JumpNotEqual = xbpf.JumpNotEqual

	// JumpGreaterThan jumps if A > operand.
	JumpGreaterThan = xbpf.JumpGreaterThan

	// JumpLessThan jumps if A < operand.
	JumpLessThan = xbpf.JumpLessThan

	// JumpGreaterOrEqual jumps if A >= operand.
	JumpGreaterOrEqual = xbpf.JumpGreaterOrEqual

	// JumpLessOrEqual jumps if A <= operand.
	JumpLessOrEqual = xbpf.JumpLessOrEqual

	// JumpBitsSet jumps if A & operand != 0.
	JumpBitsSet = xbpf.JumpBitsSet

	// JumpBitsNotSet jumps if A & operand == 0.
	JumpBitsNotSet = xbpf.JumpBitsNotSet
)

// Linux ancillary data extensions for [LoadExtension]. Only [ExtLen] is
// supported by [New] and [NewRaw] at present.
const (
	// ExtLen loads the packet length.
	ExtLen = xbpf.ExtLen

	// ExtProto loads the packet's L3 protocol type.
	ExtProto = xbpf.ExtProto

	// ExtType loads the packet type (skb->pkt_type).
	ExtType = xbpf.ExtType

	// ExtPayloadOffset loads the offset of the packet payload.
	ExtPayloadOffset = xbpf.ExtPayloadOffset

	// ExtInterfaceIndex loads the receiving interface index.
	ExtInterfaceIndex = xbpf.ExtInterfaceIndex

	// ExtNetlinkAttr loads the netlink attribute of type X at offset A.
	ExtNetlinkAttr = xbpf.ExtNetlinkAttr

	// ExtNetlinkAttrNested loads the nested netlink attribute of type X at offset A.
	ExtNetlinkAttrNested = xbpf.ExtNetlinkAttrNested

	// ExtMark loads the packet mark.
	ExtMark = xbpf.ExtMark

	// ExtQueue loads the assigned hardware queue.
	ExtQueue = xbpf.ExtQueue

	// ExtLinkLayerType loads the hardware address type.
	ExtLinkLayerType = xbpf.ExtLinkLayerType

	// ExtRXHash loads the receive hash.
	ExtRXHash = xbpf.ExtRXHash

	// ExtCPUID loads the ID of the processing CPU.
	ExtCPUID = xbpf.ExtCPUID

	// ExtVLANTag loads the VLAN tag.
	ExtVLANTag = xbpf.ExtVLANTag

	// ExtVLANTagPresent loads non-zero if the packet has a VLAN tag.
	ExtVLANTagPresent = xbpf.ExtVLANTagPresent

	// ExtVLANProto loads the VLAN TPID.
	ExtVLANProto = xbpf.ExtVLANProto

	// ExtRand loads a random 32-bit value.
	ExtRand = xbpf.ExtRand
)
