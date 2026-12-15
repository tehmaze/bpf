package cbpf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"reflect"
	"testing"

	xbpf "golang.org/x/net/bpf"
)

// byteSource hands out fuzz bytes, and zeros once they run out.
type byteSource struct{ b []byte }

func (s *byteSource) u8() uint8 {
	if len(s.b) == 0 {
		return 0
	}
	v := s.b[0]
	s.b = s.b[1:]
	return v
}

func (s *byteSource) u16() uint32 { return uint32(s.u8()) | uint32(s.u8())<<8 }
func (s *byteSource) u32() uint32 { return s.u16() | s.u16()<<16 }

// unit is a group of instructions that always executes as a whole. A
// unit's jump, if any, is its last instruction and skips whole units, so
// jump offsets stay valid however many instructions a unit expands to.
type unit func(skip func(units int) uint8) []Instruction

const (
	scratchSaveA = 15 // used by the indirect-load macro
	scratchShift = 14 // used by the shift-by-X macro
)

// genProgram builds a valid program from fuzz bytes, restricted to what
// x/net's VM implements and to where the kernel and x/net agree; see
// FuzzClassicDiff for the excluded corners.
func genProgram(src *byteSource, pktLen int) []Instruction {
	var prologue []Instruction
	withScratch := src.u8()&1 == 1
	if withScratch {
		// Kernel validation forbids reading unwritten scratch words.
		for i := 0; i < MemWords; i++ {
			prologue = append(prologue, StoreScratch{Src: RegA, N: i})
		}
	}
	// Offsets are kept below 1<<16 and X is masked before indirect loads,
	// so k+X never wraps a 32-bit int, which x/net does not model.
	offset := func() uint32 {
		if src.u8()&3 == 0 {
			return src.u32() & 0xffff
		}
		return src.u32() % uint32(pktLen+4)
	}
	size := func() int { return [...]int{1, 2, 4}[src.u8()%3] }
	reg := func() Register { return Register(src.u8() & 1) }
	aluOps := []ALUOp{ALUOpAdd, ALUOpSub, ALUOpMul, ALUOpDiv, ALUOpMod, ALUOpOr, ALUOpAnd, ALUOpXor, ALUOpShiftLeft, ALUOpShiftRight}
	conds := []JumpTest{JumpEqual, JumpNotEqual, JumpGreaterThan, JumpLessThan, JumpGreaterOrEqual, JumpLessOrEqual, JumpBitsSet, JumpBitsNotSet}
	isShift := func(op ALUOp) bool { return op == ALUOpShiftLeft || op == ALUOpShiftRight }

	var units []unit
	n := 1 + int(src.u8()%40)
	for len(units) < n {
		switch src.u8() % 14 {
		case 0, 1:
			ins := LoadAbsolute{Off: offset(), Size: size()}
			units = append(units, func(func(int) uint8) []Instruction { return []Instruction{ins} })
		case 2:
			ins := LoadIndirect{Off: offset(), Size: size()}
			units = append(units, func(func(int) uint8) []Instruction {
				return []Instruction{
					StoreScratch{Src: RegA, N: scratchSaveA}, TXA{},
					ALUOpConstant{Op: ALUOpAnd, Val: 0xffff}, TAX{},
					LoadScratch{Dst: RegA, N: scratchSaveA}, ins,
				}
			})
		case 3:
			ins := LoadMemShift{Off: offset()}
			units = append(units, func(func(int) uint8) []Instruction { return []Instruction{ins} })
		case 4:
			units = append(units, func(func(int) uint8) []Instruction { return []Instruction{LoadExtension{Num: ExtLen}} })
		case 5:
			ins := LoadConstant{Dst: reg(), Val: src.u32()}
			units = append(units, func(func(int) uint8) []Instruction { return []Instruction{ins} })
		case 6:
			var ins Instruction = LoadConstant{Dst: reg(), Val: src.u32()}
			if withScratch {
				ins = LoadScratch{Dst: reg(), N: int(src.u8() % MemWords)}
			}
			units = append(units, func(func(int) uint8) []Instruction { return []Instruction{ins} })
		case 7:
			ins := StoreScratch{Src: reg(), N: int(src.u8() % MemWords)}
			units = append(units, func(func(int) uint8) []Instruction { return []Instruction{ins} })
		case 8, 9:
			op, val := aluOps[src.u8()%uint8(len(aluOps))], src.u32()
			switch {
			case isShift(op):
				val %= 32
			case (op == ALUOpDiv || op == ALUOpMod) && val == 0:
				val = 1
			}
			ins := ALUOpConstant{Op: op, Val: val}
			units = append(units, func(func(int) uint8) []Instruction { return []Instruction{ins} })
		case 10:
			// Shifts by X: the kernel uses X&31 while x/net shifts out
			// entirely for X>=32, so keep X below 32.
			op := aluOps[src.u8()%uint8(len(aluOps))]
			units = append(units, func(func(int) uint8) []Instruction {
				if !isShift(op) {
					return []Instruction{ALUOpX{Op: op}}
				}
				return []Instruction{
					StoreScratch{Src: RegA, N: scratchShift}, TXA{},
					ALUOpConstant{Op: ALUOpAnd, Val: 31}, TAX{},
					LoadScratch{Dst: RegA, N: scratchShift}, ALUOpX{Op: op},
				}
			})
		case 11:
			ins := []Instruction{TAX{}, TXA{}}[src.u8()&1]
			units = append(units, func(func(int) uint8) []Instruction { return []Instruction{ins} })
		case 12:
			cond, val, x := conds[src.u8()%uint8(len(conds))], src.u32(), src.u8()&1 == 1
			nt, nf := int(src.u8()%6), int(src.u8()%6)
			units = append(units, func(skip func(int) uint8) []Instruction {
				if x {
					return []Instruction{JumpIfX{Cond: cond, SkipTrue: skip(nt), SkipFalse: skip(nf)}}
				}
				return []Instruction{JumpIf{Cond: cond, Val: val, SkipTrue: skip(nt), SkipFalse: skip(nf)}}
			})
		case 13:
			nj := int(src.u8() % 6)
			units = append(units, func(skip func(int) uint8) []Instruction { return []Instruction{Jump{Skip: uint32(skip(nj))}} })
		}
	}
	if src.u8()&1 == 0 {
		units = append(units, func(func(int) uint8) []Instruction { return []Instruction{RetA{}} })
	} else {
		ret := RetConstant{Val: src.u32()}
		units = append(units, func(func(int) uint8) []Instruction { return []Instruction{ret} })
	}

	// Measure the units, then emit with jumps resolved. A jump over j
	// units is clamped so that it lands on the final unit at the latest
	// and its offset fits the 8-bit field.
	noSkip := func(int) uint8 { return 0 }
	lens := make([]int, len(units))
	for i, u := range units {
		lens[i] = len(u(noSkip))
	}
	prog := append([]Instruction(nil), prologue...)
	for i, u := range units {
		skip := func(j int) uint8 {
			for ; j > 0; j-- {
				if i+1+j > len(units)-1 {
					continue
				}
				total := 0
				for _, l := range lens[i+1 : i+1+j] {
					total += l
				}
				if total <= 255 {
					return uint8(total)
				}
			}
			return 0
		}
		prog = append(prog, u(skip)...)
	}
	return prog
}

// FuzzClassicDiff compares this package's VM with golang.org/x/net/bpf on
// random valid programs and packets.
//
// The two are meant to agree wherever the kernel does. The generator stays
// clear of the places where they deliberately differ, each covered by a
// dedicated unit test instead:
//
//   - NegateA: x/net's VM does not implement it and fails the run.
//   - Shifts by X of 32 or more: the kernel masks the count with 31
//     (ALU32 in ___bpf_prog_run); x/net, like Go, yields zero. The generator
//     masks X below 32 before such shifts.
//   - Constant shifts of 32 or more: rejected by the kernel (and Validate),
//     accepted by x/net.
//   - LD IND with k+X beyond 32 bits: the kernel adds in 64 bits and
//     truncates to a signed int; x/net adds as int and bounds-checks.
//     X is masked to 16 bits and k kept below 2^16.
//   - Negative offsets (SKF_LL_OFF and so on): the kernel resolves
//     them, x/net treats them as out of range.
//   - Reads of unwritten scratch words: rejected by Validate (as in the
//     kernel), zero in x/net. Programs that read scratch start by writing
//     every word.
//   - Extensions other than LEN: x/net implements only a few of them, and
//     without metadata; they are covered by ext_test.go instead.
func FuzzClassicDiff(f *testing.F) {
	f.Add([]byte{1, 5, 0, 0, 0, 0}, pkt16)
	f.Add([]byte{0, 8, 12, 0, 0, 0, 0, 1, 1}, benchPacket)
	f.Add([]byte{1, 30, 2, 5, 6, 7, 10, 3, 11, 1, 12, 0, 0, 1, 2, 3, 4, 2, 1, 13, 2}, []byte{})
	f.Fuzz(func(t *testing.T, progBytes, pkt []byte) {
		insns := genProgram(&byteSource{progBytes}, len(pkt))
		raw, err := Assemble(insns)
		if err != nil {
			t.Fatalf("assemble: %v", err)
		}
		vm, err := NewRaw(raw)
		if err != nil {
			t.Fatalf("NewRaw rejected a generated program: %v\n%v", err, insns)
		}
		ref, err := xbpf.NewVM(insns)
		if err != nil {
			t.Fatalf("x/net rejected a generated program: %v\n%v", err, insns)
		}
		want, wantErr := ref.Run(pkt)
		if wantErr != nil {
			t.Fatalf("x/net Run: %v\n%v", wantErr, insns)
		}
		got, err := vm.Run(pkt)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if got != uint32(want) {
			t.Fatalf("Run = %#x, x/net = %#x\nprogram:\n%s\npacket: %x", got, want, listing(insns), pkt)
		}
	})
}

func listing(insns []Instruction) string {
	var b bytes.Buffer
	for i, ins := range insns {
		fmt.Fprintf(&b, "%3d: %v\n", i, ins)
	}
	return b.String()
}

// FuzzRoundTrip checks Decode(Encode(p)) == p, and the converse on bytes.
func FuzzRoundTrip(f *testing.F) {
	f.Add([]byte{0x28, 0, 0, 0, 0, 0, 0, 0x0c})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
			prog, err := Decode(b, order)
			if len(b)%8 != 0 {
				if err == nil {
					t.Fatalf("%v: Decode accepted %d bytes", order, len(b))
				}
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			if enc := Encode(prog, order); !bytes.Equal(enc, b) {
				t.Fatalf("%v: Encode(Decode(b)) = %x, want %x", order, enc, b)
			}
			back, err := Decode(Encode(prog, order), order)
			if err != nil || !reflect.DeepEqual(back, prog) {
				t.Fatalf("%v: Decode(Encode(p)) = %v, %v; want %v", order, back, err, prog)
			}
		}
	})
}
