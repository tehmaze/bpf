package object

import (
	"errors"
	"fmt"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
)

// PoisonHelper is the helper ID that replaces an instruction whose CO-RE
// relocation has no match in the target BTF, as libbpf does. No kernel has
// such a helper, so a loader that rejects unknown helpers rejects the program,
// and one that does not (the interpreter, with the helper registered by
// [Collection.NewVM]) fails when the instruction is reached.
const PoisonHelper int32 = 0xbad2310

// coreKey identifies a relocation for the cache of resolved fixups.
type coreKey struct {
	typeID uint32
	access string
	kind   btf.COREKind
}

type coreResult struct {
	fx  btf.COREFixup
	err error
}

// resolveCORE returns the fixup for r against the target BTF, once per
// distinct relocation.
func (l *loader) resolveCORE(r btf.CORERelo) (btf.COREFixup, error) {
	k := coreKey{r.TypeID, r.Access, r.Kind}
	if c, ok := l.coreCache[k]; ok {
		return c.fx, c.err
	}
	fx, err := btf.CORERelocate(r, l.coll.BTF, l.cfg.target)
	if l.coreCache == nil {
		l.coreCache = map[coreKey]coreResult{}
	}
	l.coreCache[k] = coreResult{fx, err}
	return fx, err
}

// applyCORE resolves the CO-RE relocations of the linked program out against
// the target BTF and returns the program with them applied, with the fixups
// by slot. slotOf gives the slot of each instruction of out.
//
// A relocation's value goes where the instruction keeps its constant: the
// immediate of an ALU instruction, of an LD_IMM64 (both halves), or the offset
// of a load or store. The instruction must still carry the value that the
// local BTF gives, unless the field is a bitfield, whose compiled constants
// are the compiler's own choice. When the access width of a field changes
// between the local and the target BTF, the load or store is rewritten to the
// target width if the change is safe (pointers, or unsigned integers, whose
// zero extension keeps the value); otherwise the program is rejected, as an
// unsafe load would read a wrong value silently.
//
// A relocation without a match poisons its instruction: it becomes a call of
// [PoisonHelper], with a second one in place of the second slot of an
// LD_IMM64 so that jump offsets stay valid. Relocations that cannot be
// applied are errors wrapping [ErrCORE]; all of them are reported.
func (l *loader) applyCORE(root *prep, out []ebpf.Instruction, slotOf []int, core []coreReloc) ([]ebpf.Instruction, []COREApplied, error) {
	if l.coll.BTF == nil {
		return nil, nil, fmt.Errorf("%w: %s has %d CO-RE record(s) but the object has no BTF", ErrCORE, root.name, len(core))
	}
	idx := make(map[int]int, len(out))
	for i, s := range slotOf {
		idx[s] = i
	}
	patched := make([]ebpf.Instruction, len(out))
	copy(patched, out)
	poisoned := map[int]bool{}
	var (
		applied []COREApplied
		errs    []error
	)
	for _, c := range core {
		fail := func(format string, args ...any) {
			errs = append(errs, fmt.Errorf("%w: %s, %v %q at slot %d: %s", ErrCORE, root.name, c.Relo.Kind, c.Relo.Access, c.Slot, fmt.Sprintf(format, args...)))
		}
		i, ok := idx[c.Slot]
		if !ok {
			fail("the record is not at an instruction")
			continue
		}
		fx, err := l.resolveCORE(c.Relo)
		if err != nil {
			fail("%v", err)
			continue
		}
		if fx.Poison {
			poisoned[i] = true
			applied = append(applied, COREApplied{Insn: c.Slot, Fixup: fx})
			continue
		}
		if err := patchInsn(&patched[i], fx); err != nil {
			fail("%v", err)
			continue
		}
		applied = append(applied, COREApplied{Insn: c.Slot, Fixup: fx})
	}
	if len(errs) > 0 {
		return nil, nil, errors.Join(errs...)
	}
	if len(poisoned) > 0 {
		next := make([]ebpf.Instruction, 0, len(patched)+len(poisoned))
		for i, ins := range patched {
			if !poisoned[i] {
				next = append(next, ins)
				continue
			}
			next = append(next, ebpf.CallImm(PoisonHelper))
			if ins.Slots() == 2 {
				next = append(next, ebpf.CallImm(PoisonHelper))
			}
		}
		patched = next
	}
	return patched, applied, nil
}

// patchInsn writes the target value of fx into ins.
func patchInsn(ins *ebpf.Instruction, fx btf.COREFixup) error {
	op := ins.Op
	switch {
	case op == ebpf.OpLdImm64:
		if ins.Src != 0 {
			return fmt.Errorf("LD_IMM64 with source %d is not a plain constant", ins.Src)
		}
		if !fx.Bitfield && ins.Imm64 != fx.Local {
			return stale(ins.Imm64, fx.Local)
		}
		ins.Imm64, ins.Imm = fx.Target, int32(uint32(fx.Target))
	case op.IsALU():
		if op.Source() != ebpf.SourceK {
			return fmt.Errorf("ALU instruction takes a register, not a constant")
		}
		if !fx.Bitfield && uint32(ins.Imm) != uint32(fx.Local) {
			return stale(uint64(uint32(ins.Imm)), fx.Local)
		}
		v := int64(fx.Target)
		switch {
		case v >= -1<<31 && v < 1<<31:
			ins.Imm = int32(v)
		case op.Class() == ebpf.ClassALU && fx.Target <= 1<<32-1:
			ins.Imm = int32(uint32(fx.Target))
		default:
			return fmt.Errorf("value %#x does not fit the 32-bit immediate", fx.Target)
		}
	case op.Class() == ebpf.ClassLDX || op.Class() == ebpf.ClassST || op.Class() == ebpf.ClassSTX:
		if !fx.Bitfield && int64(ins.Off) != int64(fx.Local) {
			return stale(uint64(uint16(ins.Off)), fx.Local)
		}
		if fx.Target > 1<<15-1 {
			return fmt.Errorf("offset %d does not fit the 16-bit offset of a load or store", fx.Target)
		}
		ins.Off = int16(fx.Target)
		if fx.LocalSize != fx.TargetSize && fx.Kind.IsField() {
			if !fx.ResizeSafe {
				return fmt.Errorf("the field is %d bytes in the target but %d in the object, and a load of that kind of field cannot change its width without changing the value (only pointers and unsigned integers can)", fx.TargetSize, fx.LocalSize)
			}
			var sz ebpf.Size
			switch fx.TargetSize {
			case 1:
				sz = ebpf.SizeB
			case 2:
				sz = ebpf.SizeH
			case 4:
				sz = ebpf.SizeW
			case 8:
				sz = ebpf.SizeDW
			default:
				return fmt.Errorf("a field of %d bytes cannot be loaded in one instruction", fx.TargetSize)
			}
			ins.Op = op&^ebpf.Opcode(0x18) | ebpf.Opcode(sz)
		}
	default:
		return fmt.Errorf("instruction %#02x cannot carry a CO-RE constant", uint8(op))
	}
	return nil
}

func stale(have, want uint64) error {
	return fmt.Errorf("the instruction holds %#x but the object's BTF gives %#x", have, want)
}
