package object

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// member finds a member of the first struct called name in b, looking into
// anonymous structs and unions, and returns the member with its bit offset.
// It walks the BTF types directly, apart from the code under test.
func member(b *btf.Spec, structName, field string) (btf.Member, uint32, bool) {
	var walk func(t *btf.Type, depth int) (btf.Member, uint32, bool)
	walk = func(t *btf.Type, depth int) (btf.Member, uint32, bool) {
		for _, m := range t.Members {
			if m.Name == field {
				return m, m.Offset, true
			}
			if m.Name == "" {
				if at := b.Strip(m.Type); at != nil && (at.Kind == btf.KindStruct || at.Kind == btf.KindUnion) {
					if fm, off, ok := walk(at, depth+1); ok {
						return fm, m.Offset + off, true
					}
				}
			}
		}
		return btf.Member{}, 0, false
	}
	ts := b.TypesByName(structName, btf.KindStruct)
	if len(ts) == 0 {
		return btf.Member{}, 0, false
	}
	return walk(ts[0], 0)
}

// expectedValue computes, from the target BTF alone, what the relocation r of
// the object should resolve to. exists reports whether the target has the
// thing at all; for kinds that need it, a missing thing is a poison.
func expectedValue(t *testing.T, local, target *btf.Spec, r btf.CORERelo) (val uint64, exists bool) {
	t.Helper()
	lt := local.Type(r.TypeID)
	switch {
	case r.Kind <= btf.COREFieldRShiftU64:
		// The local members are flat; the access string indexes them.
		var idx int
		if _, err := fmt.Sscanf(r.Access, "0:%d", &idx); err != nil {
			t.Fatalf("access %q: %v", r.Access, err)
		}
		field := lt.Members[idx].Name
		m, bits, ok := member(target, lt.Name, field)
		if !ok {
			return 0, false
		}
		typ := target.Strip(m.Type)
		bitfield := m.BitfieldSize != 0
		switch r.Kind {
		case btf.COREFieldExists:
			return 1, true
		case btf.COREFieldByteOffset:
			return uint64(bits / 8), true
		case btf.COREFieldByteSize:
			if bitfield {
				return 1, true // u8 containers
			}
			sz, err := target.Sizeof(m.Type)
			if err != nil {
				t.Fatal(err)
			}
			return uint64(sz), true
		case btf.COREFieldSigned:
			if typ.Kind == btf.KindInt && typ.Encoding&1 != 0 {
				return 1, true
			}
			return 0, true
		case btf.COREFieldLShiftU64:
			if !bitfield {
				t.Fatalf("no non-bitfield shifts in the fixture")
			}
			return uint64(64 - (bits%8 + m.BitfieldSize)), true
		case btf.COREFieldRShiftU64:
			return uint64(64 - m.BitfieldSize), true
		}
	case r.Kind == btf.CORETypeIDLocal:
		return uint64(r.TypeID), true
	case r.Kind == btf.COREEnumvalExists || r.Kind == btf.COREEnumvalValue:
		var idx int
		if _, err := fmt.Sscanf(r.Access, "%d", &idx); err != nil {
			t.Fatalf("access %q: %v", r.Access, err)
		}
		name := lt.Enums[idx].Name
		for _, e := range target.TypesByName(lt.Name, btf.KindEnum) {
			for _, en := range e.Enums {
				if en.Name == name {
					if r.Kind == btf.COREEnumvalExists {
						return 1, true
					}
					return en.Value, true
				}
			}
		}
		return 0, false
	default:
		ts := target.TypesByName(lt.Name, lt.Kind)
		if len(ts) == 0 {
			return 0, false
		}
		switch r.Kind {
		case btf.CORETypeExists:
			return 1, true
		case btf.CORETypeSize:
			return uint64(ts[0].Size), true
		case btf.CORETypeIDTarget:
			return uint64(ts[0].ID), true
		}
	}
	t.Fatalf("unhandled relocation %v", r.Kind)
	return 0, false
}

// patchedValue reads the constant that a relocation put into an instruction.
func patchedValue(ins ebpf.Instruction) uint64 {
	switch {
	case ins.Op == ebpf.OpLdImm64:
		return ins.Imm64
	case ins.Op.IsALU():
		return uint64(uint32(ins.Imm))
	default:
		return uint64(uint16(ins.Off))
	}
}

// TestCOREKernels relocates core.c against the vmlinux BTF of every pinned
// kernel that has one. Every value is checked against facts read from the
// kernel's BTF, and the instruction must carry it.
func TestCOREKernels(t *testing.T) {
	versions, _ := kernelSeries(t)
	var withBTF int
	for _, v := range versions {
		t.Run(v, func(t *testing.T) {
			target := kernelBTF(t, v)
			if target == nil {
				// 4.19 has no BTF: there is nothing to relocate against.
				if v != "4.19" {
					t.Fatalf("kernel %s has no BTF", v)
				}
				c := loadObject(t, "core", "bpfel")
				for _, p := range c.Programs {
					if !errors.Is(p.Err, ErrCORE) || p.Instructions != nil || len(p.CORE) != 0 {
						t.Errorf("%s without a target: err %v, %d instructions", p.Name, p.Err, len(p.Instructions))
					}
				}
				return
			}
			withBTF++
			eachObjectEndianWithTarget(t, target, func(t *testing.T, c *Collection) {
				var resolved, poisoned, absent, total int
				for _, p := range c.Programs {
					if v == "5.4" && p.Name == "core_types_and_enums" {
						// The 5.4.296 BTF holds struct task_struct twice, so
						// the target type ID has two answers: ambiguous, as
						// cilium and libbpf also treat it.
						if !errors.Is(p.Err, ErrCORE) || !strings.Contains(p.Err.Error(), "ambiguous") || p.Instructions != nil {
							t.Errorf("%s: err %v, want an ambiguity", p.Name, p.Err)
						}
						continue
					}
					if p.Err != nil || p.Instructions == nil {
						t.Errorf("%s: err %v", p.Name, p.Err)
						continue
					}
					if len(p.CORE) != len(p.core) {
						t.Errorf("%s: %d fixups for %d records", p.Name, len(p.CORE), len(p.core))
					}
					for i, a := range p.CORE {
						total++
						r := p.core[i].Relo
						if a.Insn != p.core[i].Slot || a.Fixup.Kind != r.Kind {
							t.Errorf("%s: fixup %d is %+v for record %+v", p.Name, i, a, p.core[i])
							continue
						}
						want, exists := expectedValue(t, c.BTF, target, r)
						switch {
						case !exists && !existenceKind(r.Kind):
							poisoned++
							if !a.Fixup.Poison {
								t.Errorf("%s: %v %s has no match in the kernel but is not poisoned: %+v", p.Name, r.Kind, r.Access, a.Fixup)
							}
							at := slotIndex(p.Instructions, a.Insn)
							if at < 0 || p.Instructions[at].Op != ebpf.OpCall || p.Instructions[at].Imm != PoisonHelper {
								t.Errorf("%s: slot %d is not a poison call", p.Name, a.Insn)
							}
						default:
							if !exists {
								absent++ // an existence check that gives 0
							}
							resolved++
							if a.Fixup.Poison || a.Fixup.Target != want {
								t.Errorf("%s: %v %s = %d (poison %v), want %d from the kernel's BTF", p.Name, r.Kind, r.Access, int64(a.Fixup.Target), a.Fixup.Poison, int64(want))
							}
							at := slotIndex(p.Instructions, a.Insn)
							if at < 0 {
								t.Fatalf("%s: slot %d is not an instruction", p.Name, a.Insn)
							}
							// The constants of the bitfield shifts are as the
							// kernel needs them; others must be what the BTF says.
							if got := patchedValue(p.Instructions[at]); got != want&mask(p.Instructions[at]) {
								t.Errorf("%s: slot %d holds %d, want %d", p.Name, a.Insn, got, want)
							}
						}
					}
				}
				t.Logf("kernel %s: %d records, %d resolved (%d of them existence checks that give 0), %d poisoned", v, total, resolved, absent, poisoned)
			})
		})
	}
	if withBTF == 0 {
		t.Skip("no kernel BTF cached")
	}
}

// existenceKind reports the kinds that give 0 for something missing in the
// target instead of poisoning the instruction.
func existenceKind(k btf.COREKind) bool {
	switch k {
	case btf.COREFieldExists, btf.CORETypeExists, btf.COREEnumvalExists, btf.CORETypeMatches:
		return true
	}
	return false
}

// mask is the part of a 64-bit value that an instruction's constant holds.
func mask(ins ebpf.Instruction) uint64 {
	switch {
	case ins.Op == ebpf.OpLdImm64:
		return ^uint64(0)
	case ins.Op.IsALU():
		return 1<<32 - 1
	default:
		return 1<<16 - 1
	}
}

// eachObjectEndianWithTarget loads core.c, in both byte orders, against
// target. The big endian object relocates against the same little endian
// kernel BTF, which is fine for constants.
func eachObjectEndianWithTarget(t *testing.T, target *btf.Spec, fn func(t *testing.T, c *Collection)) {
	t.Helper()
	for _, e := range endians {
		t.Run(e, func(t *testing.T) {
			c, err := LoadFile(objectDir+"/core."+e+".o", WithTargetBTF(target))
			if err != nil {
				t.Fatal(err)
			}
			fn(t, c)
		})
	}
}

// TestCORERunKernels runs the constant-only programs of core.c in the
// interpreter and compares their results with the target BTF.
func TestCORERunKernels(t *testing.T) {
	versions, _ := kernelSeries(t)
	for _, v := range versions {
		t.Run(v, func(t *testing.T) {
			target := kernelBTF(t, v)
			if target == nil {
				t.Skip("no BTF")
			}
			c, err := LoadFile(objectDir+"/core.bpfel.o", WithTargetBTF(target))
			if err != nil {
				t.Fatal(err)
			}
			task := target.TypesByName("task_struct", btf.KindStruct)[0]
			_, tgidBits, _ := member(target, "task_struct", "tgid")
			run := func(name string) uint64 {
				t.Helper()
				vm, err := c.NewVM(name, ebpf.WithProgramType(progs.TypeSocketFilter))
				if err != nil {
					t.Fatal(err)
				}
				got, err := vm.Run(make([]byte, 64))
				if err != nil {
					t.Fatal(err)
				}
				return got
			}
			if got, want := run("core_offsets"), uint64(tgidBits/8)<<32|uint64(task.Size); got != want {
				t.Errorf("core_offsets = %#x, want %#x (tgid at %d, task_struct of %d bytes)", got, want, tgidBits/8, task.Size)
			}
			_, protoBits, _ := member(target, "sk_buff", "protocol")
			want := uint64(0)<<0 | 1<<1 | 1<<2 | 1<<3 | uint64(protoBits/8)<<8 | 2<<24 | 4<<32
			if got := run("core_flags"); got != want {
				t.Errorf("core_flags = %#x, want %#x", got, want)
			}
		})
	}
}

// TestCOREPoisonRun runs a program with a relocation that has no match on the
// kernel: the run must fail with an error that names CO-RE.
func TestCOREPoisonRun(t *testing.T) {
	target := kernelBTF(t, "5.10") // has no FIXTURE_KIND_TWO, like every kernel
	if target == nil {
		t.Skip("no BTF")
	}
	c, err := LoadFile(objectDir+"/core.bpfel.o", WithTargetBTF(target))
	if err != nil {
		t.Fatal(err)
	}
	p := c.Program("core_types_and_enums")
	if p == nil || p.Err != nil || len(p.poisoned()) != 1 {
		t.Fatalf("core_types_and_enums: %+v", p)
	}
	vm, err := c.NewVM("core_types_and_enums")
	if err != nil {
		t.Fatal(err)
	}
	_, err = vm.Run(make([]byte, 24))
	if err == nil || !strings.Contains(err.Error(), "CO-RE") || !strings.Contains(err.Error(), "FIXTURE_KIND_TWO") {
		t.Errorf("run err = %v, want an error naming CO-RE and the enumerator", err)
	}

	// Without the helper that NewVM registers, the interpreter refuses the
	// program when it is made.
	if _, err = ebpf.New(p.Instructions); !errors.Is(err, bpf.ErrUnknownHelper) {
		t.Errorf("ebpf.New without the poison helper: %v, want ErrUnknownHelper", err)
	}
}

// TestCORENoTarget checks the behaviour without a target BTF: ErrCORE, no
// instructions and an explanation.
func TestCORENoTarget(t *testing.T) {
	eachObjectEndian(t, func(t *testing.T, endian string) {
		c := loadObject(t, "core", endian)
		for _, p := range c.Programs {
			if !errors.Is(p.Err, ErrCORE) || p.Instructions != nil || len(p.CORE) != 0 || !strings.Contains(p.Err.Error(), "no target BTF") {
				t.Errorf("%s: %v", p.Name, p.Err)
			}
		}
	})
}

// TestCORETargetWithoutMatch relocates against the BTF of another object,
// which has none of the types: the programs still load, the existence checks
// give 0 and everything else is poisoned, except the local type ID.
func TestCORETargetWithoutMatch(t *testing.T) {
	target, err := btf.LoadFile(objectDir + "/maps.bpfel.o")
	if err != nil {
		t.Fatal(err)
	}
	c, err := LoadFile(objectDir+"/core.bpfel.o", WithTargetBTF(target))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range c.Programs {
		if p.Err != nil {
			t.Errorf("%s: %v", p.Name, p.Err)
		}
		for _, a := range p.CORE {
			k := a.Fixup.Kind
			switch {
			case k == btf.CORETypeIDLocal:
				if a.Fixup.Poison || a.Fixup.Target == 0 {
					t.Errorf("%s: %+v", p.Name, a)
				}
			case existenceKind(k):
				if a.Fixup.Poison || a.Fixup.Target != 0 {
					t.Errorf("%s: %v = %+v, want 0", p.Name, k, a.Fixup)
				}
			default:
				if !a.Fixup.Poison {
					t.Errorf("%s: %v not poisoned: %+v", p.Name, k, a.Fixup)
				}
			}
		}
	}
}

// TestPatchInsn covers how a fixup lands in each kind of instruction, and the
// cases that must be errors rather than silently wrong code.
func TestPatchInsn(t *testing.T) {
	ldx := func(sz ebpf.Size, off int16) ebpf.Instruction {
		return ebpf.Instruction{Op: ebpf.Opcode(ebpf.ClassLDX) | ebpf.Opcode(ebpf.ModeMEM) | ebpf.Opcode(sz), Dst: ebpf.R1, Src: ebpf.R2, Off: off}
	}
	mov64 := func(imm int32) ebpf.Instruction {
		return ebpf.Instruction{Op: ebpf.Opcode(ebpf.ClassALU64) | 0xb0, Dst: ebpf.R1, Imm: imm}
	}
	mov32 := func(imm int32) ebpf.Instruction {
		return ebpf.Instruction{Op: ebpf.Opcode(ebpf.ClassALU) | 0xb0, Dst: ebpf.R1, Imm: imm}
	}
	ld64 := func(v uint64) ebpf.Instruction {
		return ebpf.Instruction{Op: ebpf.OpLdImm64, Dst: ebpf.R1, Imm: int32(uint32(v)), Imm64: v}
	}
	off := func(local, target uint64) btf.COREFixup {
		return btf.COREFixup{Kind: btf.COREFieldByteOffset, Local: local, Target: target, LocalSize: 4, TargetSize: 4}
	}
	for _, tc := range []struct {
		name string
		ins  ebpf.Instruction
		fx   btf.COREFixup
		want ebpf.Instruction // zero when an error is expected
	}{
		{"alu64 imm", mov64(4), btf.COREFixup{Kind: btf.COREFieldByteSize, Local: 4, Target: 8}, mov64(8)},
		{"alu64 negative enum", mov64(-1), btf.COREFixup{Kind: btf.COREEnumvalValue, Local: 1<<64 - 1, Target: 1<<64 - 5}, mov64(-5)},
		{"alu32 up to 32 bits", mov32(1), btf.COREFixup{Kind: btf.COREEnumvalValue, Local: 1, Target: 0xfffffff0}, mov32(-16)},
		{"alu64 over 31 bits", mov64(1), btf.COREFixup{Kind: btf.COREEnumvalValue, Local: 1, Target: 0xfffffff0}, ebpf.Instruction{}},
		{"alu64 over 32 bits", mov64(1), btf.COREFixup{Kind: btf.COREEnumvalValue, Local: 1, Target: 1 << 33}, ebpf.Instruction{}},
		{"ldimm64", ld64(27), btf.COREFixup{Kind: btf.COREEnumvalValue, Local: 27, Target: 1 << 40}, ld64(1 << 40)},
		{"ldx offset", ldx(ebpf.SizeW, 4), off(4, 2200), ldx(ebpf.SizeW, 2200)},
		{"ldx offset too large", ldx(ebpf.SizeW, 4), off(4, 40000), ebpf.Instruction{}},
		{"stale local value", ldx(ebpf.SizeW, 8), off(4, 100), ebpf.Instruction{}},
		{"bitfield skips validation", ldx(ebpf.SizeW, 8), btf.COREFixup{Kind: btf.COREFieldByteOffset, Local: 4, Target: 100, Bitfield: true, LocalSize: 1, TargetSize: 1}, ldx(ebpf.SizeW, 100)},
		{"ldx widened, safe", ldx(ebpf.SizeW, 4), btf.COREFixup{Kind: btf.COREFieldByteOffset, Local: 4, Target: 16, LocalSize: 4, TargetSize: 8, ResizeSafe: true}, ldx(ebpf.SizeDW, 16)},
		{"ldx narrowed, safe", ldx(ebpf.SizeDW, 4), btf.COREFixup{Kind: btf.COREFieldByteOffset, Local: 4, Target: 16, LocalSize: 8, TargetSize: 2, ResizeSafe: true}, ldx(ebpf.SizeH, 16)},
		{"ldx resized, unsafe", ldx(ebpf.SizeW, 4), btf.COREFixup{Kind: btf.COREFieldByteOffset, Local: 4, Target: 16, LocalSize: 4, TargetSize: 8}, ebpf.Instruction{}},
		{"ldx of an odd size", ldx(ebpf.SizeW, 4), btf.COREFixup{Kind: btf.COREFieldByteOffset, Local: 4, Target: 16, LocalSize: 4, TargetSize: 3, ResizeSafe: true}, ebpf.Instruction{}},
		{"a jump", ebpf.Instruction{Op: ebpf.OpExit}, off(0, 1), ebpf.Instruction{}},
		{"alu with a register", ebpf.Instruction{Op: ebpf.Opcode(ebpf.ClassALU64) | 0xb0 | ebpf.Opcode(ebpf.SourceX)}, off(0, 1), ebpf.Instruction{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ins := tc.ins
			err := patchInsn(&ins, tc.fx)
			if tc.want == (ebpf.Instruction{}) {
				if err == nil {
					t.Errorf("patched to %+v, want an error", ins)
				}
				return
			}
			if err != nil || ins != tc.want {
				t.Errorf("%+v, %v; want %+v", ins, err, tc.want)
			}
		})
	}
}
