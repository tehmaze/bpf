package ebpf

import (
	"math"
	"math/bits"

	"github.com/tehmaze/bpf"
)

// sizeBytes maps the size bits of an opcode (W, H, B, DW) to the access width.
var sizeBytes = [4]uint64{4, 2, 1, 8}

// exec interprets the program on m, whose registers and regions are already
// set up. Semantics follow RFC 9669 and Linux kernel/bpf/core.c
// (___bpf_prog_run); the places where they differ are documented inline.
func (vm *VM) exec(m *machine) (uint64, error) {
	ops := vm.ops
	m.vm = vm
	r := &m.regs
	budget := vm.limit
	if budget == 0 {
		budget = math.MaxUint64
	}
	frameIdx := 0
	m.enterFrame(0)
	r[10] = stackPtr(0)
	pc := 0
	for {
		if uint(pc) >= uint(len(ops)) {
			return 0, pcError(pc, bpf.ErrInvalidProgram, "execution left the program")
		}
		if budget == 0 {
			return 0, pcError(pc, bpf.ErrInstructionLimit, "")
		}
		budget--
		o := &ops[pc]
		switch Class(o.code & 7) {
		case ClassALU64:
			d := r[o.dst&15]
			s := o.imm64
			if o.code&0x08 != 0 {
				s = r[o.src&15]
			}
			switch ALUOp(o.code&0xf0) >> 4 {
			case ALUAdd >> 4:
				d += s
			case ALUSub >> 4:
				d -= s
			case ALUMul >> 4:
				d *= s
			case ALUDiv >> 4:
				// Kernel: division by zero yields 0 (verifier rewrite).
				// Signed: INT_MIN / -1 = INT_MIN (wraps, no trap).
				switch {
				case s == 0:
					d = 0
				case o.off == 0:
					d /= s
				case int64(s) == -1:
					d = -d
				default:
					d = uint64(int64(d) / int64(s))
				}
			case ALUMod >> 4:
				// Kernel: modulo by zero leaves dst unchanged.
				switch {
				case s == 0:
				case o.off == 0:
					d %= s
				case int64(s) == -1:
					d = 0
				default:
					d = uint64(int64(d) % int64(s))
				}
			case ALUOr >> 4:
				d |= s
			case ALUAnd >> 4:
				d &= s
			case ALULsh >> 4:
				d <<= s & 63
			case ALURsh >> 4:
				d >>= s & 63
			case ALUNeg >> 4:
				d = -d
			case ALUXor >> 4:
				d ^= s
			case ALUMov >> 4:
				switch o.off {
				case 8:
					d = uint64(int64(int8(s)))
				case 16:
					d = uint64(int64(int16(s)))
				case 32:
					d = uint64(int64(int32(s)))
				default:
					d = s
				}
			case ALUArsh >> 4:
				d = uint64(int64(d) >> (s & 63))
			case ALUEnd >> 4: // bswap, unconditional
				switch o.imm {
				case 16:
					d = uint64(bits.ReverseBytes16(uint16(d)))
				case 32:
					d = uint64(bits.ReverseBytes32(uint32(d)))
				default:
					d = bits.ReverseBytes64(d)
				}
			}
			r[o.dst&15] = d
			pc++

		case ClassALU:
			if ALUOp(o.code&0xf0) == ALUEnd {
				// Little-endian guest: to_le only truncates, to_be swaps.
				u := r[o.dst&15]
				be := o.code&0x08 != 0
				switch o.imm {
				case 16:
					v := uint16(u)
					if be {
						v = bits.ReverseBytes16(v)
					}
					u = uint64(v)
				case 32:
					v := uint32(u)
					if be {
						v = bits.ReverseBytes32(v)
					}
					u = uint64(v)
				default:
					if be {
						u = bits.ReverseBytes64(u)
					}
				}
				r[o.dst&15] = u
				pc++
				continue
			}
			d := uint32(r[o.dst&15])
			s := uint32(o.imm64)
			if o.code&0x08 != 0 {
				s = uint32(r[o.src&15])
			}
			switch ALUOp(o.code&0xf0) >> 4 {
			case ALUAdd >> 4:
				d += s
			case ALUSub >> 4:
				d -= s
			case ALUMul >> 4:
				d *= s
			case ALUDiv >> 4:
				switch {
				case s == 0:
					d = 0
				case o.off == 0:
					d /= s
				case int32(s) == -1:
					d = -d
				default:
					d = uint32(int32(d) / int32(s))
				}
			case ALUMod >> 4:
				// Modulo by zero: dst unchanged but still zero-extended.
				switch {
				case s == 0:
				case o.off == 0:
					d %= s
				case int32(s) == -1:
					d = 0
				default:
					d = uint32(int32(d) % int32(s))
				}
			case ALUOr >> 4:
				d |= s
			case ALUAnd >> 4:
				d &= s
			case ALULsh >> 4:
				d <<= s & 31
			case ALURsh >> 4:
				d >>= s & 31
			case ALUNeg >> 4:
				d = -d
			case ALUXor >> 4:
				d ^= s
			case ALUMov >> 4:
				switch o.off {
				case 8:
					d = uint32(int32(int8(s)))
				case 16:
					d = uint32(int32(int16(s)))
				default:
					d = s
				}
			case ALUArsh >> 4:
				d = uint32(int32(d) >> (s & 31))
			}
			r[o.dst&15] = uint64(d)
			pc++

		case ClassJMP, ClassJMP32:
			switch o.code {
			case uint8(OpJA), uint8(OpGotol):
				pc = int(o.target)
				continue
			case uint8(OpCall), uint8(OpCall) | uint8(SourceX):
				if o.code != uint8(OpCall) || o.src == uint8(CallHelper) {
					var fn HelperFunc
					if o.code == uint8(OpCall) {
						fn = vm.fns[o.target]
					} else {
						fn = vm.helpers[int32(r[o.dst&15])]
						if fn == nil {
							return 0, pcError(pc, bpf.ErrUnknownHelper, "helper %d", int64(r[o.dst&15]))
						}
					}
					c := &m.call
					c.R1, c.R2, c.R3, c.R4, c.R5 = r[1], r[2], r[3], r[4], r[5]
					ret, err := fn(c)
					if err != nil {
						return 0, &bpf.InstructionError{PC: pc, Err: err}
					}
					r[0] = ret
					// The kernel clobbers r1-r5 across a call.
					r[1], r[2], r[3], r[4], r[5] = 0, 0, 0, 0, 0
					switch c.act {
					case actExit:
						return c.exitVal, nil
					case actTail:
						for frameIdx > 0 {
							m.leaveFrame(frameIdx)
							frameIdx--
						}
						vm = c.tail
						m.vm = vm
						ops = vm.ops
						r[0], r[1] = 0, c.R1
						r[6], r[7], r[8], r[9] = 0, 0, 0, 0
						r[10] = stackPtr(0)
						c.reset()
						pc = 0
						continue
					}
					pc++
					continue
				}
				if frameIdx == maxFrames-1 {
					return 0, pcError(pc, bpf.ErrCallDepth, "more than %d frames", maxFrames)
				}
				m.frames[frameIdx] = frame{ret: pc + 1, saved: [4]uint64{r[6], r[7], r[8], r[9]}, fp: r[10]}
				frameIdx++
				m.enterFrame(frameIdx)
				r[10] = stackPtr(frameIdx)
				pc = int(o.target)
				continue
			case uint8(OpExit):
				if frameIdx == 0 {
					return r[0], nil
				}
				m.leaveFrame(frameIdx)
				frameIdx--
				f := &m.frames[frameIdx]
				r[6], r[7], r[8], r[9], r[10] = f.saved[0], f.saved[1], f.saved[2], f.saved[3], f.fp
				pc = f.ret
				continue
			}
			var a, b uint64
			var sa, sb int64
			s := o.imm64
			if o.code&0x08 != 0 {
				s = r[o.src&15]
			}
			if o.code&7 == uint8(ClassJMP32) {
				a, b = uint64(uint32(r[o.dst&15])), uint64(uint32(s))
				sa, sb = int64(int32(a)), int64(int32(b))
			} else {
				a, b = r[o.dst&15], s
				sa, sb = int64(a), int64(b)
			}
			var taken bool
			switch JumpOp(o.code&0xf0) >> 4 {
			case JumpEQ >> 4:
				taken = a == b
			case JumpGT >> 4:
				taken = a > b
			case JumpGE >> 4:
				taken = a >= b
			case JumpSET >> 4:
				taken = a&b != 0
			case JumpNE >> 4:
				taken = a != b
			case JumpSGT >> 4:
				taken = sa > sb
			case JumpSGE >> 4:
				taken = sa >= sb
			case JumpLT >> 4:
				taken = a < b
			case JumpLE >> 4:
				taken = a <= b
			case JumpSLT >> 4:
				taken = sa < sb
			case JumpSLE >> 4:
				taken = sa <= sb
			}
			if taken {
				pc = int(o.target)
			} else {
				pc++
			}

		case ClassLDX:
			n := sizeBytes[o.code>>3&3]
			addr := r[o.src&15] + uint64(int64(o.off))
			b := m.slice(addr, n, false)
			if b == nil {
				return 0, pcError(pc, bpf.ErrOutOfBounds, "load of %d bytes at %#x", n, addr)
			}
			var v uint64
			if Mode(o.code&0xe0) == ModeMEMSX {
				switch n {
				case 1:
					v = uint64(int64(int8(b[0])))
				case 2:
					v = uint64(int64(int16(le.Uint16(b))))
				default:
					v = uint64(int64(int32(le.Uint32(b))))
				}
			} else {
				switch n {
				case 1:
					v = uint64(b[0])
				case 2:
					v = uint64(le.Uint16(b))
				case 4:
					v = uint64(le.Uint32(b))
				default:
					v = le.Uint64(b)
				}
			}
			r[o.dst&15] = v
			pc++

		case ClassST, ClassSTX:
			n := sizeBytes[o.code>>3&3]
			addr := r[o.dst&15] + uint64(int64(o.off))
			if Mode(o.code&0xe0) == ModeATOMIC {
				if !m.atomic(r, o, addr) {
					return 0, pcError(pc, bpf.ErrOutOfBounds, "atomic of %d bytes at %#x", n, addr)
				}
				pc++
				continue
			}
			b := m.slice(addr, n, true)
			if b == nil {
				return 0, pcError(pc, bpf.ErrOutOfBounds, "store of %d bytes at %#x", n, addr)
			}
			v := o.imm64
			if Class(o.code&7) == ClassSTX {
				v = r[o.src&15]
			}
			switch n {
			case 1:
				b[0] = byte(v)
			case 2:
				le.PutUint16(b, uint16(v))
			case 4:
				le.PutUint32(b, uint32(v))
			default:
				le.PutUint64(b, v)
			}
			pc++

		default: // ClassLD
			if Mode(o.code&0xe0) == ModeIMM {
				if o.src == uint8(PseudoMapValue) {
					// Pointer to value 0 of an array map, plus offset;
					// the value was resolved by New.
					buf := vm.vals[o.target]
					if buf == nil {
						return 0, pcError(pc, bpf.ErrInvalidProgram, "map %d has no value for key 0", o.imm)
					}
					p, err := m.mapValue(buf)
					if err != nil {
						return 0, &bpf.InstructionError{PC: pc, Err: err}
					}
					r[o.dst&15] = p + o.imm64
				} else {
					r[o.dst&15] = o.imm64
				}
				pc += 2
				continue
			}
			// Legacy packet access (kernel: LD_ABS/LD_IND). The offset is
			// a 32-bit int: imm, plus the low 32 bits of src for IND. Network
			// byte order. A negative offset or one past the packet ends the
			// whole program with r0 = 0. Like the kernel, r1-r5 are
			// scratched (zeroed here); there is no implicit r6 context since
			// the packet region is passed separately.
			off := int64(o.imm)
			if Mode(o.code&0xe0) == ModeIND {
				off = int64(o.imm + int32(uint32(r[o.src&15])))
			}
			n := sizeBytes[o.code>>3&3]
			var pkt []byte
			if off >= 0 {
				pkt = m.slice(uint64(regionPacket)<<32|uint64(off), n, false)
			}
			if pkt == nil {
				return 0, nil
			}
			var v uint64
			switch n {
			case 1:
				v = uint64(pkt[0])
			case 2:
				v = uint64(pkt[0])<<8 | uint64(pkt[1])
			default:
				v = uint64(pkt[0])<<24 | uint64(pkt[1])<<16 | uint64(pkt[2])<<8 | uint64(pkt[3])
			}
			r[0] = v
			r[1], r[2], r[3], r[4], r[5] = 0, 0, 0, 0, 0
			pc++
		}
	}
}

// atomic executes STX|ATOMIC at addr. Kernel: ___bpf_prog_run STX_ATOMIC_W/DW.
// Memory is private to a run, so plain operations suffice; the access is
// still bounds and writability checked. It reports whether the access was
// valid.
func (m *machine) atomic(r *[16]uint64, o *op, addr uint64) bool {
	w := o.code&0x18 == uint8(SizeW)
	n := uint64(8)
	if w {
		n = 4
	}
	b := m.slice(addr, n, true)
	if b == nil {
		return false
	}
	if m.regions[addr>>32].shared {
		atomicMu.Lock()
		m.atomicRMW(r, o, b, w)
		atomicMu.Unlock()
		return true
	}
	m.atomicRMW(r, o, b, w)
	return true
}

func (m *machine) atomicRMW(r *[16]uint64, o *op, b []byte, w bool) {
	var old uint64
	if w {
		old = uint64(le.Uint32(b))
	} else {
		old = le.Uint64(b)
	}
	sv := r[o.src&15]
	if w {
		sv = uint64(uint32(sv))
	}
	nv := old
	switch AtomicOp(o.imm) {
	case AtomicAdd, AtomicAdd | AtomicFetch:
		nv = old + sv
	case AtomicOr, AtomicOr | AtomicFetch:
		nv = old | sv
	case AtomicAnd, AtomicAnd | AtomicFetch:
		nv = old & sv
	case AtomicXor, AtomicXor | AtomicFetch:
		nv = old ^ sv
	case AtomicXchg:
		nv = sv
	case AtomicCmpXchg:
		cmp := r[0]
		if w {
			cmp = uint64(uint32(cmp))
		}
		if old == cmp {
			nv = sv
		}
	}
	if w {
		le.PutUint32(b, uint32(nv))
	} else {
		le.PutUint64(b, nv)
	}
	switch AtomicOp(o.imm) {
	case AtomicCmpXchg:
		r[0] = old
	case AtomicXchg:
		r[o.src&15] = old
	default:
		if o.imm&int32(AtomicFetch) != 0 {
			r[o.src&15] = old
		}
	}
}
