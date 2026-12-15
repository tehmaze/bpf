package seccomp

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/cbpf"
)

// Opcodes of <linux/filter.h> for hand-written test programs.
const (
	tLdAbsW  = 0x20
	tLdAbsH  = 0x28
	tLdAbsB  = 0x30
	tLdIndW  = 0x40
	tLdIndH  = 0x48
	tLdIndB  = 0x50
	tLdImm   = 0x00
	tLdMem   = 0x60
	tLdLenW  = 0x80
	tLdxImm  = 0x01
	tLdxLenW = 0x81
	tLdxMshB = 0xb1
	tSt      = 0x02
	tXorK    = 0xa4
	tNeg     = 0x84
	tModK    = 0x94
	tModX    = 0x9c
	tJeqK    = 0x15
	tRetK    = 0x06
	tRetA    = 0x16
	tTxa     = 0x87
)

func stmt(op uint16, k uint32) cbpf.RawInstruction { return cbpf.RawInstruction{Op: op, K: k} }

func jmp(op uint16, k uint32, jt, jf uint8) cbpf.RawInstruction {
	return cbpf.RawInstruction{Op: op, Jt: jt, Jf: jf, K: k}
}

func TestValidateFilterRejections(t *testing.T) {
	ret := stmt(tRetK, uint32(ActAllow))
	ldw := func(k uint32) cbpf.RawInstruction { return stmt(tLdAbsW, k) }
	const skfAdOff = 0xfffff000 // SKF_AD_OFF: ancillary loads are at negative offsets
	for _, tc := range []struct {
		name string
		prog []cbpf.RawInstruction
		pc   int
	}{
		{"half-word load", []cbpf.RawInstruction{stmt(tLdAbsH, 0), ret}, 0},
		{"byte load", []cbpf.RawInstruction{stmt(tLdAbsB, 0), ret}, 0},
		{"unaligned word load", []cbpf.RawInstruction{ldw(2), ret}, 0},
		{"unaligned word load, 1", []cbpf.RawInstruction{ldw(61), ret}, 0},
		{"word load at 64", []cbpf.RawInstruction{ldw(64), ret}, 0},
		{"word load far beyond", []cbpf.RawInstruction{ldw(0x1000), ret}, 0},
		{"negative offset", []cbpf.RawInstruction{ldw(0xffe00000), ret}, 0},
		{"ancillary protocol", []cbpf.RawInstruction{ldw(skfAdOff + 0), ret}, 0},
		{"ancillary xor", []cbpf.RawInstruction{ldw(skfAdOff + 56), ret}, 0},
		{"unknown ancillary", []cbpf.RawInstruction{ldw(skfAdOff + 1), ret}, 0},
		{"indirect word", []cbpf.RawInstruction{stmt(tLdIndW, 0), ret}, 0},
		{"indirect half", []cbpf.RawInstruction{stmt(tLdIndH, 0), ret}, 0},
		{"indirect byte", []cbpf.RawInstruction{stmt(tLdIndB, 0), ret}, 0},
		{"msh", []cbpf.RawInstruction{stmt(tLdxMshB, 0), ret}, 0},
		{"mod k", []cbpf.RawInstruction{stmt(tLdImm, 7), stmt(tModK, 3), ret}, 1},
		{"mod x", []cbpf.RawInstruction{stmt(tLdxImm, 3), stmt(tModX, 0), ret}, 1},
		{"generic: empty", nil, -1},
		{"generic: no return", []cbpf.RawInstruction{stmt(tLdImm, 1)}, -1},
		{"generic: jump out", []cbpf.RawInstruction{jmp(tJeqK, 0, 5, 0), ret}, 0},
		{"generic: bad opcode", []cbpf.RawInstruction{{Op: 0xffff}, ret}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateFilter(tc.prog)
			if !errors.Is(err, bpf.ErrInvalidInstruction) && !errors.Is(err, bpf.ErrInvalidProgram) {
				t.Fatalf("err = %v", err)
			}
			var ie *bpf.InstructionError
			if tc.pc >= 0 && (!errors.As(err, &ie) || ie.PC != tc.pc) {
				t.Errorf("err = %v, want InstructionError at pc %d", err, tc.pc)
			}
			// NewFilter rejects the same programs.
			if _, err := NewFilter(tc.prog, binary.LittleEndian); err == nil {
				t.Error("NewFilter accepted the program")
			}
		})
	}
}

func TestValidateFilterAccepts(t *testing.T) {
	prog := []cbpf.RawInstruction{
		stmt(tLdAbsW, 0), stmt(tLdAbsW, 60),
		stmt(tLdLenW, 0), stmt(tLdxLenW, 0),
		stmt(tXorK, 1), stmt(tNeg, 0), stmt(tSt, 0), stmt(tLdMem, 0),
		stmt(tRetK, uint32(ActKillProcess)),
	}
	if err := ValidateFilter(prog); err != nil {
		t.Fatal(err)
	}
	// Plain cbpf.Validate accepts what seccomp rejects, so the checks differ.
	if err := cbpf.Validate([]cbpf.RawInstruction{stmt(tLdAbsB, 0), stmt(tRetK, 0)}); err != nil {
		t.Fatal(err)
	}
}

// unitFilter is a hand-written filter: allow only AUDIT_ARCH_X86_64
// (0xc000003e); there, return ERRNO(EPERM) for nr 41 unless the low 32 bits
// of arg0 are 1, and KILL_PROCESS for nr 59; allow everything else.
func unitFilter() []cbpf.RawInstruction {
	return []cbpf.RawInstruction{
		0:  stmt(tLdAbsW, 4),
		1:  jmp(tJeqK, 0xc000003e, 1, 0),
		2:  stmt(tRetK, uint32(ActKillThread)),
		3:  stmt(tLdAbsW, 0),
		4:  jmp(tJeqK, 41, 0, 4),
		5:  stmt(tLdAbsW, 16), // low word of args[0] on little-endian
		6:  jmp(tJeqK, 1, 2, 0),
		7:  stmt(tRetK, uint32(ActErrno(1))),
		8:  stmt(tRetK, uint32(ActAllow)),
		9:  jmp(tJeqK, 59, 0, 1),
		10: stmt(tRetK, uint32(ActKillProcess)),
		11: stmt(tRetK, uint32(ActAllow)),
	}
}

func TestFilterRun(t *testing.T) {
	f, err := NewFilter(unitFilter(), binary.LittleEndian)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		d    Data
		want Action
	}{
		{"wrong arch", Data{NR: 1, Arch: 0xc00000b7}, ActKillThread},
		{"read allowed", Data{NR: 0, Arch: 0xc000003e}, ActAllow},
		{"socket ok", Data{NR: 41, Arch: 0xc000003e, Args: [6]uint64{1}}, ActAllow},
		{"socket denied", Data{NR: 41, Arch: 0xc000003e, Args: [6]uint64{2}}, ActErrno(1)},
		{"execve", Data{NR: 59, Arch: 0xc000003e}, ActKillProcess},
	} {
		got, err := f.Run(&tc.d)
		if err != nil || got != tc.want {
			t.Errorf("%s: got %v, %v, want %v", tc.name, got, err, tc.want)
		}
	}
}

func TestFilterRunDoesNotAllocate(t *testing.T) {
	f, err := NewFilter(unitFilter(), binary.LittleEndian)
	if err != nil {
		t.Fatal(err)
	}
	d := &Data{NR: 41, Arch: 0xc000003e}
	if n := testing.AllocsPerRun(100, func() { _, _ = f.Run(d) }); n != 0 {
		t.Errorf("Filter.Run allocates %v times", n)
	}
}

func TestFilterByteOrder(t *testing.T) {
	// The same program on a big-endian layout reads args[0]'s high word at
	// offset 16 and its low word at offset 20.
	prog := []cbpf.RawInstruction{
		stmt(tLdAbsW, 16),
		jmp(tJeqK, 7, 0, 1),
		stmt(tRetK, uint32(ActAllow)),
		stmt(tRetK, uint32(ActErrno(3))),
	}
	d := Data{Args: [6]uint64{7<<32 | 9}}
	native := ActErrno(3)
	if binary.NativeEndian.Uint16([]byte{0, 1}) == 1 {
		native = ActAllow
	}
	for _, tc := range []struct {
		order binary.ByteOrder
		want  Action
	}{
		{binary.BigEndian, ActAllow},
		{binary.LittleEndian, ActErrno(3)},
		{binary.NativeEndian, native},
	} {
		f, err := NewFilter(prog, tc.order)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := f.Run(&d); got != tc.want {
			t.Errorf("%v: got %v, want %v", tc.order, got, tc.want)
		}
	}
}

func TestFilterLen(t *testing.T) {
	for name, prog := range map[string][]cbpf.RawInstruction{
		"LD LEN":  {stmt(tLdLenW, 0), stmt(tRetA, 0)},
		"LDX LEN": {stmt(tLdxLenW, 0), stmt(tTxa, 0), stmt(tRetA, 0)},
	} {
		f, err := NewFilter(prog, binary.LittleEndian)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := f.Run(&Data{}); got != DataSize {
			t.Errorf("%s = %d, want %d", name, got, DataSize)
		}
	}
}

func TestNewFilterErrors(t *testing.T) {
	prog := []cbpf.RawInstruction{stmt(tRetK, uint32(ActAllow))}
	if _, err := NewFilter(prog, nil); !errors.Is(err, bpf.ErrInvalidProgram) {
		t.Errorf("nil order: %v", err)
	}
	if _, err := NewFilter(prog, weirdOrder{}); !errors.Is(err, bpf.ErrInvalidProgram) {
		t.Errorf("odd order: %v", err)
	}
}

func TestActionMasks(t *testing.T) {
	for _, c := range []struct {
		got, want Action
	}{
		{ActKillProcess, 0x80000000}, {ActKillThread, 0}, {ActTrap, 0x00030000},
		{ActErrnoBase, 0x00050000}, {ActNotify, 0x7fc00000}, {ActTraceBase, 0x7ff00000},
		{ActLog, 0x7ffc0000}, {ActAllow, 0x7fff0000},
		{RetActionFull, 0xffff0000}, {RetAction, 0x7fff0000}, {RetData, 0xffff},
	} {
		if c.got != c.want {
			t.Errorf("constant %#x, want %#x", uint32(c.got), uint32(c.want))
		}
	}
	a := ActErrno(13)
	if a.Kind() != ActErrnoBase || a.Data() != 13 {
		t.Errorf("ActErrno(13): Kind %v, Data %d", a.Kind(), a.Data())
	}
	if k := (ActKillProcess | 7).Kind(); k != ActKillProcess {
		t.Errorf("Kind keeps the kill-process bit: got %v", k)
	}
}

// TestAssemblerSeccompShape checks that the output of a seccomp-shaped
// program built with [cbpf.Assembler] passes ValidateFilter.
func TestAssemblerSeccompShape(t *testing.T) {
	var a cbpf.Assembler
	a.Emit(cbpf.LoadAbsolute{Off: 0, Size: 4})
	a.JumpIf(cbpf.JumpEqual, 59, "kill", "")
	a.JumpIf(cbpf.JumpGreaterOrEqual, 0x40000000, "kill", "ok")
	a.Label("ok")
	a.Emit(cbpf.RetConstant{Val: uint32(ActAllow)})
	a.Label("kill")
	a.Emit(cbpf.RetConstant{Val: uint32(ActKillProcess)})
	prog, err := a.Assemble()
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateFilter(prog); err != nil {
		t.Error(err)
	}
}

// BenchmarkSeccompDockerDefault runs the libseccomp-exported docker default
// profile for an allowed and a denied system call.
func BenchmarkSeccompDockerDefault(b *testing.B) {
	prog := loadBin(b, "docker_default")
	f, err := NewFilter(prog, binary.LittleEndian)
	if err != nil {
		b.Fatal(err)
	}
	const archX8664 = 0xc000003e
	for _, c := range []struct {
		name string
		nr   int32
	}{{"read", 0}, {"reboot", 169}, {"unknown", 9999}} {
		b.Run(c.name, func(b *testing.B) {
			d := Data{NR: c.nr, Arch: archX8664}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := f.Run(&d); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// FuzzSeccompDiff checks the seccomp filter against the plain VM: a program
// that passes ValidateFilter must give the same verdict when its loads are
// replaced by immediate loads of the words of the marshalled seccomp_data
// (and its length loads by 64), run by the ordinary packet VM.
func FuzzSeccompDiff(f *testing.F) {
	f.Add([]byte{0x20, 0, 0, 0, 4, 0, 0, 0, 0x15, 0, 0, 0, 0x3e, 0, 0, 0xc0, 6, 0, 0, 0, 0, 0, 0xff, 0x7f}, uint32(0xc000003e), uint64(1), true)
	f.Fuzz(func(t *testing.T, progBytes []byte, arch uint32, arg uint64, big bool) {
		if len(progBytes) > 8*64 {
			progBytes = progBytes[:8*64]
		}
		progBytes = progBytes[:len(progBytes)/8*8]
		prog, err := cbpf.Decode(progBytes, binary.LittleEndian)
		if err != nil || ValidateFilter(prog) != nil {
			return
		}
		var order binary.ByteOrder = binary.LittleEndian
		if big {
			order = binary.BigEndian
		}
		d := Data{NR: int32(arg), Arch: arch, InstructionPointer: arg * 3, Args: [6]uint64{arg, ^arg, uint64(arch)<<32 | uint64(arch), 1, 2, arg >> 7}}
		data := d.Marshal(order)
		plain := make([]cbpf.RawInstruction, len(prog))
		copy(plain, prog)
		for i, ins := range plain {
			switch ins.Op {
			case opLdAbsW:
				plain[i] = cbpf.RawInstruction{Op: tLdImm, K: order.Uint32(data[ins.K:])}
			case opLdLenW:
				plain[i] = cbpf.RawInstruction{Op: tLdImm, K: DataSize}
			case opLdxLenW:
				plain[i] = cbpf.RawInstruction{Op: tLdxImm, K: DataSize}
			}
		}
		sf, err := NewFilter(prog, order)
		if err != nil {
			t.Fatal(err)
		}
		pvm, err := cbpf.NewRaw(plain)
		if err != nil {
			t.Fatalf("transformed program rejected: %v", err)
		}
		got, err := sf.Run(&d)
		if err != nil {
			t.Fatal(err)
		}
		want, _ := pvm.Run(nil)
		if uint32(got) != want {
			t.Fatalf("seccomp filter %v, plain VM %#x", got, want)
		}
	})
}
