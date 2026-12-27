package ebpf

import (
	"errors"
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
	m.vm = vm
	m.budget = vm.limit
	if m.budget == 0 {
		m.budget = math.MaxUint64
	}
	m.frame = 0
	m.enterFrame(0)
	m.regs[10] = stackPtr(0)
	return m.settleRefs(m.loop(0, 0))
}

// loop runs the instructions from pc, which is in the frame base, until that
// frame executes EXIT, and returns r0. The outermost call, with base 0,
// ends the program. A helper that calls back into the program (see
// [Call.Callback]) starts another loop one frame deeper, which shares the
// registers, the frames and the instruction budget.
func (m *machine) loop(pc, base int) (uint64, error) {
	vm := m.vm
	ops := vm.ops
	r := &m.regs
	budget := m.budget
	frameIdx := base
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
				case AddrSpaceCastOff:
					// addr_space_cast. Imm 1 (from as(1) to as(0)): the
					// kernel's fixups make it the 32-bit move "wD = wS"; the
					// arena base is added by the memory accesses. Imm 1<<16
					// (from as(0) to as(1)): the x86 JIT puts the upper half
					// of the arena's user address on the low 32 bits and
					// keeps a zero low half as NULL. There is no arena here,
					// so that upper half is 0 and both are "wD = wS".
					d = uint64(uint32(s))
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
				if o.code != uint8(OpCall) || o.src == uint8(CallHelper) || o.src == uint8(CallKfunc) {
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
					m.budget, m.frame = budget, frameIdx
					ret, err := fn(c)
					budget = m.budget
					if m.halted {
						return m.haltVal, nil
					}
					if err != nil {
						var ie *bpf.InstructionError
						if errors.As(err, &ie) {
							return 0, err // a failure inside a callback keeps its own PC
						}
						return 0, &bpf.InstructionError{PC: pc, Err: err}
					}
					r[0] = ret
					// The kernel clobbers r1-r5 across a call.
					r[1], r[2], r[3], r[4], r[5] = 0, 0, 0, 0, 0
					switch c.act {
					case actExit:
						m.halted, m.haltVal = true, c.exitVal
						return c.exitVal, nil
					case actTail:
						if base != 0 {
							return 0, pcError(pc, bpf.ErrInvalidProgram, "tail call from a callback")
						}
						m.loops[0] = maxMayGoto
						for frameIdx > 0 {
							m.leaveFrame(frameIdx)
							frameIdx--
						}
						vm = c.tail
						m.vm = vm
						ops = vm.ops
						r[0], r[1] = 0, c.R1
						r[6], r[7], r[8], r[9] = 0, 0, 0, 0
						// The target has a frame of its own, with
						// its own budget; what the caller left in it
						// stays.
						m.mapStack(0)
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
			case uint8(OpGotox):
				// The register holds a jump table entry, regionInsn<<32 |
				// slot. A program that Validate accepted only has such values
				// from a table, but a helper or a store could have changed
				// the register, so it is checked.
				v := r[o.dst&15]
				if v>>32 != regionInsn || uint64(uint32(v)) >= uint64(len(ops)) || ops[uint32(v)].code == opPlaceholder {
					return 0, pcError(pc, bpf.ErrInvalidProgram, "gotox to %#x, not an instruction", v)
				}
				pc = int(uint32(v))
				continue
			case uint8(OpMayGoto):
				// Kernel: the verifier rewrites it to "if counter == 0 goto
				// off; counter--" on a hidden slot of the frame's stack,
				// which the frame sets to BPF_MAX_LOOPS when it starts.
				if m.loops[frameIdx] == 0 {
					pc = int(o.target)
				} else {
					m.loops[frameIdx]--
					pc++
				}
				continue
			case uint8(OpExit):
				if frameIdx == base {
					m.budget = budget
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
			if b == nil && m.growStack(addr) {
				b = m.slice(addr, n, false)
			}
			if b == nil {
				if m.ctx != nil && addr>>32 == regionCtx {
					v, err := m.ctxLoad(addr, n, Mode(o.code&0xe0) == ModeMEMSX)
					if err != nil {
						return 0, &bpf.InstructionError{PC: pc, Err: err}
					}
					r[o.dst&15] = v
					pc++
					continue
				}
				if addr>>32 >= uint64(len(m.regions)) && m.env.Kernel != nil {
					r[o.dst&15] = m.kernelLoad(addr, n, Mode(o.code&0xe0) == ModeMEMSX)
					pc++
					continue
				}
				if m.vm.probeMem {
					// A load through a BTF pointer that no region maps:
					// the kernel's probe load faults quietly and yields 0
					// (0 is its own sign extension). That covers NULL and
					// near-NULL pointers (region 0), addresses past the
					// regions, and a load that starts in a region and
					// runs past its end: the probe read of such a load
					// fails as a whole, it does not return the bytes that
					// are inside.
					r[o.dst&15] = 0
					pc++
					continue
				}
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
			atomic := Mode(o.code&0xe0) == ModeATOMIC
			if atomic && AtomicOp(o.imm) == AtomicLoadAcq {
				// dst = zero-extended *(src + off); the source register is
				// the pointer here, unlike the read-modify-write forms.
				addr := r[o.src&15] + uint64(int64(o.off))
				v, ok := m.loadAcquire(addr, n)
				if !ok {
					return 0, pcError(pc, bpf.ErrOutOfBounds, "load-acquire of %d bytes at %#x", n, addr)
				}
				r[o.dst&15] = v
				pc++
				continue
			}
			addr := r[o.dst&15] + uint64(int64(o.off))
			if atomic && AtomicOp(o.imm) != AtomicStoreRel {
				if !m.atomic(r, o, addr) {
					return 0, pcError(pc, bpf.ErrOutOfBounds, "atomic of %d bytes at %#x", n, addr)
				}
				pc++
				continue
			}
			b := m.slice(addr, n, true)
			if b == nil && m.growStack(addr) {
				b = m.slice(addr, n, true)
			}
			if b == nil {
				if m.ctx != nil && addr>>32 == regionCtx {
					v := o.imm64
					if Class(o.code&7) == ClassSTX {
						v = r[o.src&15]
					}
					if err := m.ctxStore(addr, n, v); err != nil {
						return 0, &bpf.InstructionError{PC: pc, Err: err}
					}
					pc++
					continue
				}
				return 0, pcError(pc, bpf.ErrOutOfBounds, "store of %d bytes at %#x", n, addr)
			}
			v := o.imm64
			if Class(o.code&7) == ClassSTX {
				v = r[o.src&15]
			}
			// A store-release is a plain store here: a run is
			// single-threaded, so only the width matters. Memory that other
			// runs can reach, a map value, is written under the lock of the
			// atomics.
			if atomic && m.regions[addr>>32].shared {
				atomicMu.Lock()
				putUint(b, n, v)
				atomicMu.Unlock()
			} else {
				putUint(b, n, v)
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
					p, err := m.addRegion(region{buf: buf, writable: o.flags&(opReadOnly|opRdonlyProg) == 0,
						unreadable: o.flags&opWronlyProg != 0, shared: o.flags&opReadOnly == 0})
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
			// byte order. A negative offset is relative to a header (see
			// packetIndex); one that misses the packet ends the whole
			// program with r0 = 0. Like the kernel, r1-r5 are scratched
			// (zeroed here); there is no implicit r6 context since the
			// packet region is passed separately.
			off := o.imm
			if Mode(o.code&0xe0) == ModeIND {
				off = o.imm + int32(uint32(r[o.src&15]))
			}
			n := sizeBytes[o.code>>3&3]
			var pkt []byte
			if idx := m.legacyIndex(vm, off); idx >= 0 {
				pkt = m.slice(uint64(regionPacket)<<32|uint64(idx), n, false)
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

// Offsets of the legacy packet loads that are relative to a header
// (SKF_LL_OFF and SKF_NET_OFF in include/uapi/linux/filter.h).
const (
	skfNetOff = -0x100000
	skfLLOff  = -0x200000
)

// packetIndex converts the offset of LD_ABS or LD_IND to an index into the
// packet, or -1 if it addresses nothing. This is the kernel's
// bpf_skb_load_helper_convert_offset: a non-negative offset is the index; one
// from SKF_NET_OFF up to -1 is relative to the network header and fails if no
// network offset was given (see [WithNetworkOffset]); one from SKF_LL_OFF up
// to SKF_NET_OFF is relative to the link layer header, the start of the
// packet; anything lower fails.
func (vm *VM) packetIndex(off int32) int64 {
	switch {
	case off >= 0:
		return int64(off)
	case off >= skfNetOff:
		if vm.netOff < 0 {
			return -1
		}
		return int64(off) - skfNetOff + int64(vm.netOff)
	case off >= skfLLOff:
		return int64(off) - skfLLOff
	}
	return -1
}

// putUint stores the low n bytes of v, little endian, in b.
func putUint(b []byte, n, v uint64) {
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
}

// loadAcquire reads the n bytes at addr, zero-extended. It reports whether
// the access was valid. Like the atomics, a read of memory that other runs
// can reach is done under their lock.
func (m *machine) loadAcquire(addr, n uint64) (uint64, bool) {
	b := m.access(addr, n, false)
	if b == nil {
		return 0, false
	}
	if m.regions[addr>>32].shared {
		atomicMu.Lock()
		defer atomicMu.Unlock()
	}
	switch n {
	case 1:
		return uint64(b[0]), true
	case 2:
		return uint64(le.Uint16(b)), true
	case 4:
		return uint64(le.Uint32(b)), true
	}
	return le.Uint64(b), true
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
	b := m.access(addr, n, true)
	if b == nil || m.regions[addr>>32].unreadable {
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
