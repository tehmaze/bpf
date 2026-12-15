package bpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func TestValidateSeccompRejections(t *testing.T) {
	ret := stmt(clsRET|srcK, SeccompRetAllow)
	ldw := func(k uint32) RawInstruction { return stmt(clsLD|sizeW|modeABS, k) }
	for _, tc := range []struct {
		name string
		prog []RawInstruction
		pc   int
	}{
		{"half-word load", []RawInstruction{stmt(clsLD|sizeH|modeABS, 0), ret}, 0},
		{"byte load", []RawInstruction{stmt(clsLD|sizeB|modeABS, 0), ret}, 0},
		{"unaligned word load", []RawInstruction{ldw(2), ret}, 0},
		{"unaligned word load, 1", []RawInstruction{ldw(61), ret}, 0},
		{"word load at 64", []RawInstruction{ldw(64), ret}, 0},
		{"word load far beyond", []RawInstruction{ldw(0x1000), ret}, 0},
		{"negative offset", []RawInstruction{ldw(kneg(-0x200000)), ret}, 0},
		{"ancillary protocol", []RawInstruction{ldAnc(skfAdProtocol), ret}, 0},
		{"ancillary xor", []RawInstruction{ldAnc(skfAdAluXorX), ret}, 0},
		{"unknown ancillary", []RawInstruction{ldAnc(1), ret}, 0},
		{"indirect word", []RawInstruction{stmt(clsLD|sizeW|modeIND, 0), ret}, 0},
		{"indirect half", []RawInstruction{stmt(clsLD|sizeH|modeIND, 0), ret}, 0},
		{"indirect byte", []RawInstruction{stmt(clsLD|sizeB|modeIND, 0), ret}, 0},
		{"msh", []RawInstruction{stmt(clsLDX|sizeB|modeMSH, 0), ret}, 0},
		{"mod k", []RawInstruction{stmt(clsLD|modeIMM, 7), stmt(clsALU|aluMOD|srcK, 3), ret}, 1},
		{"mod x", []RawInstruction{stmt(clsLDX|modeIMM, 3), stmt(clsALU|aluMOD|srcX, 0), ret}, 1},
		{"generic: empty", nil, -1},
		{"generic: no return", []RawInstruction{stmt(clsLD|modeIMM, 1)}, -1},
		{"generic: jump out", []RawInstruction{jump(clsJMP|jmpJEQ|srcK, 0, 5, 0), ret}, 0},
		{"generic: bad opcode", []RawInstruction{{Op: 0xffff}, ret}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateSeccomp(tc.prog)
			if !errors.Is(err, ErrInvalidInstruction) && !errors.Is(err, ErrInvalidProgram) {
				t.Fatalf("err = %v", err)
			}
			var ie *InstructionError
			if tc.pc >= 0 && (!errors.As(err, &ie) || ie.PC != tc.pc) {
				t.Errorf("err = %v, want InstructionError at pc %d", err, tc.pc)
			}
			// The same programs also fail NewRaw in seccomp mode.
			if _, err := NewRaw(tc.prog, WithSeccomp(binary.LittleEndian)); err == nil {
				t.Error("NewRaw accepted the program")
			}
		})
	}
}

func TestValidateSeccompAccepts(t *testing.T) {
	prog := []RawInstruction{
		stmt(clsLD|sizeW|modeABS, 0), stmt(clsLD|sizeW|modeABS, 60),
		stmt(clsLD|sizeW|modeLEN, 0), stmt(clsLDX|sizeW|modeLEN, 0),
		stmt(clsALU|aluXOR|srcK, 1), stmt(clsALU|aluNEG, 0), stmt(clsST, 0), stmt(clsLD|modeMEM, 0),
		stmt(clsRET|srcK, SeccompRetKillProcess),
	}
	if err := ValidateSeccomp(prog); err != nil {
		t.Fatal(err)
	}
	// Plain Validate accepts what seccomp rejects, so the checks differ.
	if err := Validate([]RawInstruction{stmt(clsLD|sizeB|modeABS, 0), stmt(clsRET|srcK, 0)}); err != nil {
		t.Fatal(err)
	}
}

func TestSeccompDataMarshal(t *testing.T) {
	d := SeccompData{
		NR: -1, Arch: 0xc00000b7, InstructionPointer: 0x0102030405060708,
		Args: [6]uint64{1, 2, 3, 4, 5, 0xfffffffffffffffe},
	}
	le := d.Marshal(binary.LittleEndian)
	if len(le) != SeccompDataSize {
		t.Fatalf("len = %d", len(le))
	}
	for off, want := range map[int]uint32{0: 0xffffffff, 4: 0xc00000b7, 8: 0x05060708, 12: 0x01020304, 16: 1, 20: 0, 56: 0xfffffffe, 60: 0xffffffff} {
		if got := binary.LittleEndian.Uint32(le[off:]); got != want {
			t.Errorf("LE word at %d = %#x, want %#x", off, got, want)
		}
	}
	be := d.Marshal(binary.BigEndian)
	for off, want := range map[int]uint32{0: 0xffffffff, 4: 0xc00000b7, 8: 0x01020304, 12: 0x05060708, 16: 0, 20: 1, 56: 0xffffffff, 60: 0xfffffffe} {
		if got := binary.BigEndian.Uint32(be[off:]); got != want {
			t.Errorf("BE word at %d = %#x, want %#x", off, got, want)
		}
	}
}

// unitSeccFilter is a hand-written filter: allow only AUDIT_ARCH_X86_64
// (0xc000003e); there, return ERRNO(EPERM) for nr 41 unless the low 32 bits
// of arg0 are 1, and KILL_PROCESS for nr 59; allow everything else.
func unitSeccFilter() []RawInstruction {
	return []RawInstruction{
		0:  stmt(clsLD|sizeW|modeABS, 4),
		1:  jump(clsJMP|jmpJEQ|srcK, 0xc000003e, 1, 0),
		2:  stmt(clsRET|srcK, SeccompRetKillThread),
		3:  stmt(clsLD|sizeW|modeABS, 0),
		4:  jump(clsJMP|jmpJEQ|srcK, 41, 0, 4),
		5:  stmt(clsLD|sizeW|modeABS, 16), // low word of args[0] on little-endian
		6:  jump(clsJMP|jmpJEQ|srcK, 1, 2, 0),
		7:  stmt(clsRET|srcK, SeccompRetErrno|1),
		8:  stmt(clsRET|srcK, SeccompRetAllow),
		9:  jump(clsJMP|jmpJEQ|srcK, 59, 0, 1),
		10: stmt(clsRET|srcK, SeccompRetKillProcess),
		11: stmt(clsRET|srcK, SeccompRetAllow),
	}
}

func TestRunSeccomp(t *testing.T) {
	vm, err := NewRaw(unitSeccFilter(), WithSeccomp(binary.LittleEndian))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		d    SeccompData
		want uint32
	}{
		{"wrong arch", SeccompData{NR: 1, Arch: 0xc00000b7}, SeccompRetKillThread},
		{"read allowed", SeccompData{NR: 0, Arch: 0xc000003e}, SeccompRetAllow},
		{"socket ok", SeccompData{NR: 41, Arch: 0xc000003e, Args: [6]uint64{1}}, SeccompRetAllow},
		{"socket denied", SeccompData{NR: 41, Arch: 0xc000003e, Args: [6]uint64{2}}, SeccompRetErrno | 1},
		{"execve", SeccompData{NR: 59, Arch: 0xc000003e}, SeccompRetKillProcess},
	} {
		got, err := vm.RunSeccomp(&tc.d)
		if err != nil || got != tc.want {
			t.Errorf("%s: got %#x, %v, want %#x", tc.name, got, err, tc.want)
		}
		// Run takes the marshalled form.
		got, err = vm.Run(tc.d.Marshal(binary.LittleEndian))
		if err != nil || got != tc.want {
			t.Errorf("%s via Run: got %#x, %v, want %#x", tc.name, got, err, tc.want)
		}
	}
	if n := testing.AllocsPerRun(100, func() { _, _ = vm.RunSeccomp(&SeccompData{NR: 41, Arch: 0xc000003e}) }); n != 0 {
		t.Errorf("RunSeccomp allocates %v times", n)
	}
}

func TestSeccompByteOrder(t *testing.T) {
	// The same program on a big-endian layout reads args[0]'s high word at
	// offset 16 and its low word at offset 20.
	prog := []RawInstruction{
		stmt(clsLD|sizeW|modeABS, 16),
		jump(clsJMP|jmpJEQ|srcK, 7, 0, 1),
		stmt(clsRET|srcK, SeccompRetAllow),
		stmt(clsRET|srcK, SeccompRetErrno|3),
	}
	d := SeccompData{Args: [6]uint64{7<<32 | 9}}
	for _, tc := range []struct {
		order binary.ByteOrder
		want  uint32
	}{
		{binary.BigEndian, SeccompRetAllow},
		{binary.LittleEndian, SeccompRetErrno | 3},
		{binary.NativeEndian, map[bool]uint32{true: SeccompRetAllow, false: SeccompRetErrno | 3}[binary.NativeEndian.Uint16([]byte{0, 1}) == 1]},
	} {
		vm, err := NewRaw(prog, WithSeccomp(tc.order))
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := vm.RunSeccomp(&d); got != tc.want {
			t.Errorf("%v: got %#x, want %#x", tc.order, got, tc.want)
		}
	}
}

func TestSeccompLen(t *testing.T) {
	prog := []RawInstruction{stmt(clsLD|sizeW|modeLEN, 0), retAcc}
	vm, err := NewRaw(prog, WithSeccomp(binary.LittleEndian))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := vm.RunSeccomp(&SeccompData{}); got != 64 {
		t.Errorf("LD LEN = %d", got)
	}
	prog = []RawInstruction{stmt(clsLDX|sizeW|modeLEN, 0), txa, retAcc}
	vm, _ = NewRaw(prog, WithSeccomp(binary.LittleEndian))
	if got, _ := vm.RunSeccomp(&SeccompData{}); got != 64 {
		t.Errorf("LDX LEN = %d", got)
	}
}

func TestSeccompVMErrors(t *testing.T) {
	prog := []RawInstruction{stmt(clsRET|srcK, SeccompRetAllow)}
	if _, err := NewRaw(prog, WithSeccomp(nil)); !errors.Is(err, ErrInvalidProgram) {
		t.Errorf("nil order: %v", err)
	}
	vm, err := NewRaw(prog, WithSeccomp(binary.LittleEndian))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vm.Run(make([]byte, 10)); !errors.Is(err, ErrShortBuffer) {
		t.Errorf("short input: %v", err)
	}
	plain, _ := NewRaw(prog)
	if _, err := plain.RunSeccomp(&SeccompData{}); !errors.Is(err, ErrInvalidProgram) {
		t.Errorf("RunSeccomp on a packet VM: %v", err)
	}
}

func TestSeccompConstants(t *testing.T) {
	for _, c := range []struct {
		got, want uint32
	}{
		{SeccompRetKillProcess, 0x80000000}, {SeccompRetKillThread, 0}, {SeccompRetTrap, 0x00030000},
		{SeccompRetErrno, 0x00050000}, {SeccompRetUserNotif, 0x7fc00000}, {SeccompRetTrace, 0x7ff00000},
		{SeccompRetLog, 0x7ffc0000}, {SeccompRetAllow, 0x7fff0000},
		{SeccompRetActionFull, 0xffff0000}, {SeccompRetAction, 0x7fff0000}, {SeccompRetData, 0xffff},
	} {
		if c.got != c.want {
			t.Errorf("constant %#x, want %#x", c.got, c.want)
		}
	}
}

func TestSeccompDataUnmarshal(t *testing.T) {
	d := SeccompData{
		NR: -1, Arch: 0xc00000b7, InstructionPointer: 0x0102030405060708,
		Args: [6]uint64{1, 2, 3, 4, 5, 0xfffffffffffffffe},
	}
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian, binary.NativeEndian} {
		var got SeccompData
		if err := got.Unmarshal(d.Marshal(order), order); err != nil {
			t.Fatal(err)
		}
		if got != d {
			t.Errorf("%v round trip: got %+v, want %+v", order, got, d)
		}
	}
	var got SeccompData
	for _, n := range []int{0, 63, 65, 128} {
		if err := got.Unmarshal(make([]byte, n), binary.LittleEndian); !errors.Is(err, ErrShortBuffer) {
			t.Errorf("len %d: err = %v, want ErrShortBuffer", n, err)
		}
	}
}

func FuzzSeccompDataRoundTrip(f *testing.F) {
	f.Add(make([]byte, 64), true)
	f.Add(bytes.Repeat([]byte{0xff}, 64), false)
	f.Fuzz(func(t *testing.T, b []byte, big bool) {
		var order binary.ByteOrder = binary.LittleEndian
		if big {
			order = binary.BigEndian
		}
		var d SeccompData
		err := d.Unmarshal(b, order)
		if len(b) != SeccompDataSize {
			if !errors.Is(err, ErrShortBuffer) {
				t.Fatalf("len %d: err = %v", len(b), err)
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(d.Marshal(order), b) {
			t.Fatalf("Marshal(Unmarshal(b)) != b")
		}
	})
}
