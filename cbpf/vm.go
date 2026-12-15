package cbpf

import (
	"encoding/binary"
	"fmt"
	"math"

	"github.com/tehmaze/bpf"
)

// Option configures a [VM]. Options are applied by [New] and [NewRaw].
type Option func(*config)

// config collects the settings applied by [Option] values.
type config struct {
	meta       Metadata
	ctx        bool // WithContext was given
	order      binary.ByteOrder
	size       uint32
	big        bool // byte order of the context, set by checkContext
	validators []func([]RawInstruction) error
}

// WithContext makes the VM run over a fixed-size context of size bytes
// instead of a packet, the way the kernel runs seccomp filters over struct
// seccomp_data:
//
//   - all multi-byte loads (LD W/H ABS and LD W/H IND) read in order instead
//     of network (big-endian) order;
//   - LD LEN and LDX LEN yield size;
//   - [VM.Run], [VM.RunPacket] and [VM.RunMeta] fail with an error wrapping
//     [bpf.ErrShortBuffer] unless len(pkt) == size;
//   - [NewRaw] and [New] reject any ancillary load (k of 0xfffff000 and up)
//     and any absolute load that does not fit in size bytes, with an error
//     wrapping [bpf.ErrInvalidInstruction] inside a [*bpf.InstructionError]
//     naming the instruction.
//
// order must be [binary.LittleEndian], [binary.BigEndian] or
// [binary.NativeEndian], and size must be greater than zero; otherwise
// [NewRaw] fails with an error wrapping [bpf.ErrInvalidProgram]. Running over
// a byte array on the stack does not allocate. Combine WithContext with
// [WithValidator] for further restrictions, such as the alignment rules of
// seccomp.
func WithContext(order binary.ByteOrder, size uint32) Option {
	return func(c *config) {
		c.ctx, c.order, c.size = true, order, size
	}
}

// WithValidator adds an extra check that [NewRaw] and [New] run on the raw
// program after [Validate] (and after the [WithContext] checks) and before
// compiling it. The error of fn is returned unchanged. Several validators
// all run, in the order of the options, until one fails. A nil fn is
// ignored.
func WithValidator(fn func([]RawInstruction) error) Option {
	return func(c *config) {
		if fn != nil {
			c.validators = append(c.validators, fn)
		}
	}
}

// opcode is the dense internal operation code a classic instruction is
// compiled to. Splitting instructions by operand source and width lets Run
// dispatch with one integer switch and no further decoding.
type opcode uint8

const (
	// Opcode 0 is reserved: no instruction compiles to it, so a zero op is never valid.
	_ opcode = iota

	opLdAbsW
	opLdAbsH
	opLdAbsB
	opLdIndW
	opLdIndH
	opLdIndB
	opLdMsh
	opLdLen
	opLdxLen
	opLdImm
	opLdxImm
	opLdMem
	opLdxMem
	opSt
	opStx

	opAddK
	opSubK
	opMulK
	opDivK
	opModK
	opAndK
	opOrK
	opXorK
	opLshK
	opRshK
	opAddX
	opSubX
	opMulX
	opDivX
	opModX
	opAndX
	opOrX
	opXorX
	opLshX
	opRshX
	opNeg

	opJa
	opJeqK
	opJgtK
	opJgeK
	opJsetK
	opJeqX
	opJgtX
	opJgeX
	opJsetX

	opTax
	opTxa
	opRetK
	opRetA

	// opLdExt loads Linux ancillary data; k is the SKF_AD_* number.
	opLdExt

	// The little-endian loads of WithContext. Big-endian context loads
	// are the ordinary network-order loads.
	opLdAbsWLE
	opLdAbsHLE
	opLdIndWLE
	opLdIndHLE

	// opCtxCheck is the first instruction of a WithContext program: it
	// fails the run unless the input is k bytes. Packet programs do not
	// pay for the check.
	opCtxCheck
)

// op is one compiled instruction. Jump offsets are relative to the next
// instruction, as in the sock_filter encoding; for opJa the offset is k.
type op struct {
	code   opcode
	jt, jf uint8
	k      uint32
}

// VM runs a validated classic BPF program. A VM is immutable once built and
// safe for concurrent use by multiple goroutines.
type VM struct {
	prog []op
	meta Metadata // default metadata for Run and RunPacket
}

// New assembles prog, validates it and compiles it for execution.
//
// Every Linux ancillary extension of the kernel is supported; see [Metadata]
// for the data they read. With [WithContext] the VM runs over a fixed-size
// structure instead of a packet.
func New(prog []Instruction, opts ...Option) (*VM, error) {
	raw, err := Assemble(prog)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", bpf.ErrInvalidInstruction, err)
	}
	return NewRaw(raw, opts...)
}

// NewRaw validates prog (see [Validate], then the checks of [WithContext] and
// [WithValidator]) and compiles it for execution.
func NewRaw(prog []RawInstruction, opts ...Option) (*VM, error) {
	var cfg config
	for _, o := range opts {
		if o != nil {
			o(&cfg)
		}
	}
	if err := Validate(prog); err != nil {
		return nil, err
	}
	if cfg.ctx {
		if err := checkContext(prog, &cfg); err != nil {
			return nil, err
		}
	}
	for _, fn := range cfg.validators {
		if err := fn(prog); err != nil {
			return nil, err
		}
	}
	ops := make([]op, 0, len(prog)+1)
	if cfg.ctx {
		ops = append(ops, op{code: opCtxCheck, k: cfg.size})
	}
	for pc, ins := range prog {
		o, err := compile(ins, &cfg)
		if err != nil {
			return nil, &bpf.InstructionError{PC: pc, Err: err}
		}
		ops = append(ops, o)
	}
	return &VM{prog: ops, meta: cfg.meta}, nil
}

// bigEndian reports whether order is big-endian (true) or little-endian
// (false); any other byte order is an error. It looks at what order does
// rather than at its type, so that [binary.NativeEndian] is accepted.
func bigEndian(order binary.ByteOrder) (bool, error) {
	if order == nil {
		return false, fmt.Errorf("%w: WithContext needs a byte order", bpf.ErrInvalidProgram)
	}
	switch order.Uint32([]byte{1, 2, 3, 4}) {
	case 0x01020304:
		return true, nil
	case 0x04030201:
		return false, nil
	}
	return false, fmt.Errorf("%w: WithContext byte order %v is neither little nor big endian", bpf.ErrInvalidProgram, order)
}

// checkContext applies the WithContext restrictions to a validated program
// and records the byte order in cfg.
func checkContext(prog []RawInstruction, cfg *config) error {
	if cfg.size == 0 {
		return fmt.Errorf("%w: WithContext size must be greater than zero", bpf.ErrInvalidProgram)
	}
	big, err := bigEndian(cfg.order)
	if err != nil {
		return err
	}
	cfg.big = big
	for pc, ins := range prog {
		var width uint64
		switch ins.Op & (clsMask | modeMask | sizeMask) {
		case clsLD | modeABS | sizeW:
			width = 4
		case clsLD | modeABS | sizeH:
			width = 2
		case clsLD | modeABS | sizeB, clsLDX | modeMSH | sizeB:
			width = 1
		default:
			continue
		}
		switch {
		case ins.K >= 0xfffff000:
			return &bpf.InstructionError{PC: pc, Err: fmt.Errorf("%w: ancillary load %#x is not available in a %d-byte context", bpf.ErrInvalidInstruction, ins.K, cfg.size)}
		case uint64(ins.K)+width > uint64(cfg.size):
			return &bpf.InstructionError{PC: pc, Err: fmt.Errorf("%w: %d-byte load at %d exceeds the %d-byte context", bpf.ErrInvalidInstruction, width, ins.K, cfg.size)}
		}
	}
	return nil
}

var (
	aluK = map[uint16]opcode{
		aluADD: opAddK, aluSUB: opSubK, aluMUL: opMulK, aluDIV: opDivK, aluMOD: opModK,
		aluAND: opAndK, aluOR: opOrK, aluXOR: opXorK, aluLSH: opLshK, aluRSH: opRshK,
	}
	jmpK = map[uint16]opcode{jmpJEQ: opJeqK, jmpJGT: opJgtK, jmpJGE: opJgeK, jmpJSET: opJsetK}
)

// otherOps maps the remaining (non-ALU, non-jump) opcodes.
var otherOps = map[uint16]opcode{
	clsLD | sizeW | modeABS:  opLdAbsW,
	clsLD | sizeH | modeABS:  opLdAbsH,
	clsLD | sizeB | modeABS:  opLdAbsB,
	clsLD | sizeW | modeIND:  opLdIndW,
	clsLD | sizeH | modeIND:  opLdIndH,
	clsLD | sizeB | modeIND:  opLdIndB,
	clsLDX | sizeB | modeMSH: opLdMsh,
	clsLD | sizeW | modeLEN:  opLdLen,
	clsLDX | sizeW | modeLEN: opLdxLen,
	clsLD | modeIMM:          opLdImm,
	clsLDX | modeIMM:         opLdxImm,
	clsLD | modeMEM:          opLdMem,
	clsLDX | modeMEM:         opLdxMem,
	clsST:                    opSt,
	clsSTX:                   opStx,
	clsMISC | miscTAX:        opTax,
	clsMISC | miscTXA:        opTxa,
	clsRET | srcK:            opRetK,
	clsRET | retA:            opRetA,
}

// compile translates one validated instruction.
func compile(ins RawInstruction, cfg *config) (op, error) {
	o := op{jt: ins.Jt, jf: ins.Jf, k: ins.K}
	switch ins.Op & clsMask {
	case clsALU:
		if ins.Op == clsALU|aluNEG {
			o.code = opNeg
			break
		}
		o.code = aluK[ins.Op&opMask]
		if ins.Op&srcX != 0 {
			o.code += opAddX - opAddK
		}
	case clsJMP:
		if ins.Op == clsJMP|jmpJA {
			o.code = opJa
			break
		}
		o.code = jmpK[ins.Op&opMask]
		if ins.Op&srcX != 0 {
			o.code += opJeqX - opJeqK
		}
	default:
		code, ok := otherOps[ins.Op]
		if !ok {
			return op{}, fmt.Errorf("%w: unknown opcode %#04x", bpf.ErrInvalidInstruction, ins.Op)
		}
		o.code = code
	}
	if cfg.ctx {
		// checkContext admits only loads inside the context. The length
		// loads become constants, as the kernel makes them for seccomp.
		switch o.code {
		case opLdAbsW:
			if !cfg.big {
				o.code = opLdAbsWLE
			}
		case opLdAbsH:
			if !cfg.big {
				o.code = opLdAbsHLE
			}
		case opLdIndW:
			if !cfg.big {
				o.code = opLdIndWLE
			}
		case opLdIndH:
			if !cfg.big {
				o.code = opLdIndHLE
			}
		case opLdLen:
			o = op{code: opLdImm, k: cfg.size}
		case opLdxLen:
			o = op{code: opLdxImm, k: cfg.size}
		}
		return o, nil
	}
	if (o.code == opLdAbsW || o.code == opLdAbsH || o.code == opLdAbsB) && ins.K >= 0xfffff000 {
		// Validate already established that k names a known ancillary
		// load. Its size is ignored, as in the kernel.
		o.code = opLdExt
		o.k = uint32(int32(ins.K) - skfAdOff)
	}
	return o, nil
}

// offset resolves a load offset (a k, or k+X, reinterpreted as the kernel's
// signed int) to an index into the packet, or -1 if it addresses nothing.
//
// Non-negative offsets address the packet. Offsets from SKF_LL_OFF up to
// SKF_NET_OFF are relative to the link-layer header, which is the start of
// the buffer. Offsets from SKF_NET_OFF up to zero are relative to the
// network header at index net, or fail if net is negative (no network
// header is known), as in bpf_skb_load_helper_convert_offset.
func offset(off int32, net int) int {
	if off >= 0 {
		return int(off)
	}
	if off >= skfNetOff {
		if net < 0 {
			return -1
		}
		return int(off-skfNetOff) + net
	}
	if off >= skfLLOff {
		return int(off - skfLLOff)
	}
	return -1
}

func loadB(pkt []byte, off int32, net int) (uint32, bool) {
	i := offset(off, net)
	if i < 0 || i >= len(pkt) {
		return 0, false
	}
	return uint32(pkt[i]), true
}

func loadH(pkt []byte, off int32, net int) (uint32, bool) {
	i := offset(off, net)
	if i < 0 || i > len(pkt)-2 {
		return 0, false
	}
	return uint32(binary.BigEndian.Uint16(pkt[i:])), true
}

func loadHLE(pkt []byte, off int32, net int) (uint32, bool) {
	i := offset(off, net)
	if i < 0 || i > len(pkt)-2 {
		return 0, false
	}
	return uint32(binary.LittleEndian.Uint16(pkt[i:])), true
}

func loadWLE(pkt []byte, off int32, net int) (uint32, bool) {
	i := offset(off, net)
	if i < 0 || i > len(pkt)-4 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(pkt[i:]), true
}

func loadW(pkt []byte, off int32, net int) (uint32, bool) {
	i := offset(off, net)
	if i < 0 || i > len(pkt)-4 {
		return 0, false
	}
	return binary.BigEndian.Uint32(pkt[i:]), true
}

// Run executes the program over pkt and returns its verdict: the number of
// bytes of the packet to accept, where zero means reject. LD LEN yields
// len(pkt). Registers A, X and the scratch memory start at zero on every run.
//
// As in the kernel, a load outside the packet ends the program with the
// result zero, as does a division or modulus by a zero X. Neither is an
// error. Shifts by X use only the low five bits of X.
//
// The error is nil for every program built by [New] and [NewRaw], except that
// with [WithContext] it wraps [bpf.ErrShortBuffer] when len(pkt) is not the
// context size.
func (v *VM) Run(pkt []byte) (uint32, error) {
	return v.RunPacket(pkt, uint32(min(uint64(len(pkt)), math.MaxUint32)))
}

// RunPacket is like [VM.Run] but takes the packet's original (wire) length
// separately from the captured bytes. Packet loads are bounded by len(pkt),
// while LD LEN, LDX LEN and ExtLen yield wireLen, as libpcap does for
// snap-truncated captures. Run(pkt) equals RunPacket(pkt, len(pkt)).
func (v *VM) RunPacket(pkt []byte, wireLen uint32) (uint32, error) {
	return v.run(pkt, wireLen, &v.meta)
}

// RunMeta is like [VM.RunPacket] but takes the per-packet metadata that
// ancillary loads read (see [Metadata]), instead of the defaults given to
// [WithMetadata]. A nil md selects those defaults. md replaces the defaults
// as a whole; fields are not merged. RunMeta neither modifies nor retains md,
// so one Metadata may be shared by concurrent runs as long as nobody writes
// to it.
//
// The name follows [VM.RunPacket]: Run takes bytes, RunPacket adds the wire
// length, RunMeta adds the metadata. Calls to RunMeta do not allocate.
func (v *VM) RunMeta(pkt []byte, wireLen uint32, md *Metadata) (uint32, error) {
	if md == nil {
		md = &v.meta
	}
	return v.run(pkt, wireLen, md)
}

func (v *VM) run(pkt []byte, wireLen uint32, md *Metadata) (uint32, error) {
	net := -1
	if md.HasNetworkOffset && md.NetworkOffset >= 0 {
		net = md.NetworkOffset
	}
	var (
		a, x uint32
		mem  [MemWords]uint32
		ok   bool
	)
	prog := v.prog
	for pc := 0; pc < len(prog); pc++ {
		o := &prog[pc]
		switch o.code {
		case opLdAbsW:
			if a, ok = loadW(pkt, int32(o.k), net); !ok {
				return 0, nil
			}
		case opLdAbsH:
			if a, ok = loadH(pkt, int32(o.k), net); !ok {
				return 0, nil
			}
		case opLdAbsB:
			if a, ok = loadB(pkt, int32(o.k), net); !ok {
				return 0, nil
			}
		case opLdIndW:
			if a, ok = loadW(pkt, int32(x+o.k), net); !ok {
				return 0, nil
			}
		case opLdIndH:
			if a, ok = loadH(pkt, int32(x+o.k), net); !ok {
				return 0, nil
			}
		case opLdIndB:
			if a, ok = loadB(pkt, int32(x+o.k), net); !ok {
				return 0, nil
			}
		case opLdMsh:
			var b uint32
			if b, ok = loadB(pkt, int32(o.k), net); !ok {
				return 0, nil
			}
			x = (b & 0xf) << 2
		case opCtxCheck:
			if uint64(len(pkt)) != uint64(o.k) {
				return 0, fmt.Errorf("%w: context is %d bytes, want %d", bpf.ErrShortBuffer, len(pkt), o.k)
			}
		case opLdAbsWLE:
			if a, ok = loadWLE(pkt, int32(o.k), net); !ok {
				return 0, nil
			}
		case opLdAbsHLE:
			if a, ok = loadHLE(pkt, int32(o.k), net); !ok {
				return 0, nil
			}
		case opLdIndWLE:
			if a, ok = loadWLE(pkt, int32(x+o.k), net); !ok {
				return 0, nil
			}
		case opLdIndHLE:
			if a, ok = loadHLE(pkt, int32(x+o.k), net); !ok {
				return 0, nil
			}
		case opLdExt:
			var exit bool
			if a, exit = ancillary(o.k, pkt, md, a, x); exit {
				return a, nil
			}
		case opLdLen:
			a = wireLen
		case opLdxLen:
			x = wireLen
		case opLdImm:
			a = o.k
		case opLdxImm:
			x = o.k
		case opLdMem:
			a = mem[o.k&(MemWords-1)]
		case opLdxMem:
			x = mem[o.k&(MemWords-1)]
		case opSt:
			mem[o.k&(MemWords-1)] = a
		case opStx:
			mem[o.k&(MemWords-1)] = x

		case opAddK:
			a += o.k
		case opSubK:
			a -= o.k
		case opMulK:
			a *= o.k
		case opDivK:
			a /= o.k // k != 0: checked by Validate
		case opModK:
			a %= o.k
		case opAndK:
			a &= o.k
		case opOrK:
			a |= o.k
		case opXorK:
			a ^= o.k
		case opLshK:
			a <<= o.k & 31 // k < 32: checked by Validate
		case opRshK:
			a >>= o.k & 31
		case opAddX:
			a += x
		case opSubX:
			a -= x
		case opMulX:
			a *= x
		case opDivX:
			if x == 0 {
				return 0, nil
			}
			a /= x
		case opModX:
			if x == 0 {
				return 0, nil
			}
			a %= x
		case opAndX:
			a &= x
		case opOrX:
			a |= x
		case opXorX:
			a ^= x
		case opLshX:
			a <<= x & 31
		case opRshX:
			a >>= x & 31
		case opNeg:
			a = -a

		case opJa:
			pc += int(o.k)
		case opJeqK:
			pc += cond(a == o.k, o)
		case opJgtK:
			pc += cond(a > o.k, o)
		case opJgeK:
			pc += cond(a >= o.k, o)
		case opJsetK:
			pc += cond(a&o.k != 0, o)
		case opJeqX:
			pc += cond(a == x, o)
		case opJgtX:
			pc += cond(a > x, o)
		case opJgeX:
			pc += cond(a >= x, o)
		case opJsetX:
			pc += cond(a&x != 0, o)

		case opTax:
			x = a
		case opTxa:
			a = x
		case opRetK:
			return o.k, nil
		case opRetA:
			return a, nil
		default:
			return 0, fmt.Errorf("%w: internal opcode %d at pc %d", bpf.ErrInvalidInstruction, o.code, pc)
		}
	}
	// Unreachable for validated programs, which end with a return.
	return 0, nil
}

// cond returns the number of instructions to skip for a conditional jump.
func cond(taken bool, o *op) int {
	if taken {
		return int(o.jt)
	}
	return int(o.jf)
}
