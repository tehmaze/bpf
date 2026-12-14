package bpf

import xbpf "golang.org/x/net/bpf"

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
