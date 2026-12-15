package cbpf

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
)

// ctxStruct is the 16-byte context of these tests, laid out like a C
// struct { u32 a; u16 b; u16 c; u32 d; u32 e; } in the given byte order.
func ctxStruct(order binary.ByteOrder, a uint32, b, c uint16, d, e uint32) []byte {
	buf := make([]byte, 16)
	order.PutUint32(buf[0:], a)
	order.PutUint16(buf[4:], b)
	order.PutUint16(buf[6:], c)
	order.PutUint32(buf[8:], d)
	order.PutUint32(buf[12:], e)
	return buf
}

// retLoad is a program that loads into A and returns it.
func retLoad(ld RawInstruction) []RawInstruction {
	return []RawInstruction{ld, {Op: clsRET | retA}}
}

func TestWithContextLoads(t *testing.T) {
	const ctxSize = 16
	orders := []struct {
		name  string
		order binary.ByteOrder
	}{
		{"little", binary.LittleEndian},
		{"big", binary.BigEndian},
		{"native", binary.NativeEndian},
	}
	// Distinct bytes everywhere, so that a load in the wrong order, or at
	// the wrong offset, gives a different number.
	const (
		a = 0x01020304
		b = 0x0506
		c = 0x0708
		d = 0x090a0b0c
		e = 0x0d0e0f10
	)
	loads := []struct {
		name string
		prog []RawInstruction
		want uint32
	}{
		{"word at 0", retLoad(RawInstruction{Op: clsLD | sizeW | modeABS, K: 0}), a},
		{"half at 4", retLoad(RawInstruction{Op: clsLD | sizeH | modeABS, K: 4}), b},
		{"half at 6", retLoad(RawInstruction{Op: clsLD | sizeH | modeABS, K: 6}), c},
		{"word at 12", retLoad(RawInstruction{Op: clsLD | sizeW | modeABS, K: 12}), e},
		{"unaligned word at 6", nil, 0}, // filled in below
		{"word indirect", []RawInstruction{
			{Op: clsLDX | modeIMM, K: 8},
			{Op: clsLD | sizeW | modeIND, K: 4},
			{Op: clsRET | retA},
		}, e},
		{"half indirect", []RawInstruction{
			{Op: clsLDX | modeIMM, K: 2},
			{Op: clsLD | sizeH | modeIND, K: 4},
			{Op: clsRET | retA},
		}, c},
		{"ld len", retLoad(RawInstruction{Op: clsLD | sizeW | modeLEN}), ctxSize},
		{"ldx len", []RawInstruction{
			{Op: clsLDX | sizeW | modeLEN},
			{Op: clsMISC | miscTXA},
			{Op: clsRET | retA},
		}, ctxSize},
	}
	for _, o := range orders {
		t.Run(o.name, func(t *testing.T) {
			ctx := ctxStruct(o.order, a, b, c, d, e)
			for _, l := range loads {
				prog, want := l.prog, l.want
				if l.name == "unaligned word at 6" {
					// Not aligned to four bytes, which a context does not
					// require: bytes 6..9 are c and the top half of d.
					prog = retLoad(RawInstruction{Op: clsLD | sizeW | modeABS, K: 6})
					want = o.order.Uint32(ctx[6:])
				}
				vm, err := NewRaw(prog, WithContext(o.order, ctxSize))
				if err != nil {
					t.Fatalf("%s: %v", l.name, err)
				}
				got, err := vm.Run(ctx)
				if err != nil || got != want {
					t.Errorf("%s: got %#x, %v; want %#x", l.name, got, err, want)
				}
			}
		})
	}

	// The same program reads the same bytes differently in the two orders,
	// and the packet default (network order) is the big-endian reading.
	prog := retLoad(RawInstruction{Op: clsLD | sizeW | modeABS, K: 0})
	raw := []byte{1, 2, 3, 4}
	for _, tc := range []struct {
		name string
		opts []Option
		want uint32
	}{
		{"packet", nil, 0x01020304},
		{"big", []Option{WithContext(binary.BigEndian, 4)}, 0x01020304},
		{"little", []Option{WithContext(binary.LittleEndian, 4)}, 0x04030201},
	} {
		vm, err := NewRaw(prog, tc.opts...)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := vm.Run(raw); got != tc.want {
			t.Errorf("%s: got %#x, want %#x", tc.name, got, tc.want)
		}
	}
}

// TestWithContextLenIgnoresWireLength: LEN is the context size, whatever
// wire length RunPacket is given.
func TestWithContextLenIgnoresWireLength(t *testing.T) {
	vm, err := NewRaw(retLoad(RawInstruction{Op: clsLD | sizeW | modeLEN}), WithContext(binary.LittleEndian, 8))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := vm.RunPacket(make([]byte, 8), 1500); err != nil || got != 8 {
		t.Errorf("got %d, %v; want 8", got, err)
	}
}

func TestWithContextRejectsLoads(t *testing.T) {
	const size = 16
	tests := []struct {
		name string
		prog []RawInstruction
		pc   int // -1: accepted
	}{
		{"word at the end", retLoad(RawInstruction{Op: clsLD | sizeW | modeABS, K: 12}), -1},
		{"half at the end", retLoad(RawInstruction{Op: clsLD | sizeH | modeABS, K: 14}), -1},
		{"byte at the end", retLoad(RawInstruction{Op: clsLD | sizeB | modeABS, K: 15}), -1},
		{"word straddles the end", retLoad(RawInstruction{Op: clsLD | sizeW | modeABS, K: 13}), 0},
		{"half straddles the end", retLoad(RawInstruction{Op: clsLD | sizeH | modeABS, K: 15}), 0},
		{"byte past the end", retLoad(RawInstruction{Op: clsLD | sizeB | modeABS, K: 16}), 0},
		{"word far past the end", retLoad(RawInstruction{Op: clsLD | sizeW | modeABS, K: 1 << 20}), 0},
		{"word at a negative offset", retLoad(RawInstruction{Op: clsLD | sizeW | modeABS, K: 0xffffff00}), 0},
		{"msh past the end", []RawInstruction{{Op: clsLDX | sizeB | modeMSH, K: 16}, {Op: clsRET | srcK}}, 0},
		{"msh in range", []RawInstruction{{Op: clsLDX | sizeB | modeMSH, K: 15}, {Op: clsRET | srcK}}, -1},
		{"ancillary word", retLoad(RawInstruction{Op: clsLD | sizeW | modeABS, K: 0xfffff000 + skfAdProtocol}), 0},
		{"ancillary packet type", retLoad(RawInstruction{Op: clsLD | sizeW | modeABS, K: 0xfffff000 + skfAdPkttype}), 0},
		{"ancillary behind a good load", []RawInstruction{
			{Op: clsLD | sizeW | modeABS, K: 0},
			{Op: clsLD | sizeW | modeABS, K: 0xfffff000 + skfAdProtocol},
			{Op: clsRET | retA},
		}, 1},
		{"indirect loads are checked at run time", []RawInstruction{
			{Op: clsLDX | modeIMM, K: 100},
			{Op: clsLD | sizeW | modeIND, K: 0},
			{Op: clsRET | retA},
		}, -1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewRaw(tc.prog, WithContext(binary.LittleEndian, size))
			if tc.pc < 0 {
				if err != nil {
					t.Fatalf("rejected: %v", err)
				}
				return
			}
			if !errors.Is(err, bpf.ErrInvalidInstruction) {
				t.Fatalf("err = %v, want bpf.ErrInvalidInstruction", err)
			}
			var ie *bpf.InstructionError
			if !errors.As(err, &ie) || ie.PC != tc.pc {
				t.Errorf("err = %v, want *bpf.InstructionError at pc %d", err, tc.pc)
			}
		})
	}
}

// TestWithContextIndirectOutOfRange: an indirect load that misses the
// context ends the program with zero, as a packet load does.
func TestWithContextIndirectOutOfRange(t *testing.T) {
	prog := []RawInstruction{
		{Op: clsLDX | modeIMM, K: 100},
		{Op: clsLD | sizeW | modeIND, K: 0},
		{Op: clsRET | srcK, K: 7},
	}
	vm, err := NewRaw(prog, WithContext(binary.LittleEndian, 16))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := vm.Run(make([]byte, 16)); err != nil || got != 0 {
		t.Errorf("got %d, %v; want 0", got, err)
	}
}

func TestWithContextBadOptions(t *testing.T) {
	prog := retLoad(RawInstruction{Op: clsLD | sizeW | modeABS})
	tests := []struct {
		name string
		opt  Option
	}{
		{"nil order", WithContext(nil, 4)},
		{"size zero", WithContext(binary.LittleEndian, 0)},
		{"odd order", WithContext(oddOrder{binary.BigEndian}, 4)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			vm, err := NewRaw(prog, tc.opt)
			if !errors.Is(err, bpf.ErrInvalidProgram) || vm != nil {
				t.Errorf("got %v, %v; want bpf.ErrInvalidProgram", vm, err)
			}
		})
	}
	if _, err := New([]Instruction{RetConstant{Val: 1}}, WithContext(binary.LittleEndian, 0)); !errors.Is(err, bpf.ErrInvalidProgram) {
		t.Errorf("New: err = %v, want bpf.ErrInvalidProgram", err)
	}
}

// oddOrder is a byte order that is neither little nor big endian.
type oddOrder struct{ binary.ByteOrder }

func (oddOrder) Uint32([]byte) uint32 { return 0x01010101 }

func TestWithContextWrongLength(t *testing.T) {
	vm, err := NewRaw(retLoad(RawInstruction{Op: clsLD | sizeW | modeABS}), WithContext(binary.BigEndian, 8))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 4, 7, 9, 64} {
		pkt := make([]byte, n)
		if _, err := vm.Run(pkt); !errors.Is(err, bpf.ErrShortBuffer) {
			t.Errorf("Run(%d bytes): err = %v, want bpf.ErrShortBuffer", n, err)
		}
		if _, err := vm.RunPacket(pkt, 8); !errors.Is(err, bpf.ErrShortBuffer) {
			t.Errorf("RunPacket(%d bytes): err = %v, want bpf.ErrShortBuffer", n, err)
		}
		if _, err := vm.RunMeta(pkt, 8, nil); !errors.Is(err, bpf.ErrShortBuffer) {
			t.Errorf("RunMeta(%d bytes): err = %v, want bpf.ErrShortBuffer", n, err)
		}
	}
	if _, err := vm.Run(make([]byte, 8)); err != nil {
		t.Errorf("Run(8 bytes): %v", err)
	}
}

// TestWithContextRunDoesNotAllocate: a context built on the stack stays on
// the stack.
func TestWithContextRunDoesNotAllocate(t *testing.T) {
	// The bytes 1, 2, 3, 4 at offset 4 read as this word in each order. The
	// context is filled without an interface call, which would make it
	// escape.
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		want := order.Uint32([]byte{1, 2, 3, 4})
		prog := []RawInstruction{
			{Op: clsLD | sizeW | modeABS, K: 4},
			{Op: clsJMP | jmpJEQ, K: want, Jf: 1},
			{Op: clsRET | srcK, K: 1},
			{Op: clsRET | srcK},
		}
		vm, err := NewRaw(prog, WithContext(order, 16))
		if err != nil {
			t.Fatal(err)
		}
		var sink uint32
		allocs := testing.AllocsPerRun(100, func() {
			var buf [16]byte
			buf[4], buf[5], buf[6], buf[7] = 1, 2, 3, 4
			v, err := vm.Run(buf[:])
			if err != nil {
				t.Fatal(err)
			}
			sink += v
		})
		if allocs != 0 {
			t.Errorf("%v: %v allocs per run, want 0", order, allocs)
		}
		if sink != 101 {
			t.Errorf("%v: verdicts sum to %d, want 101", order, sink)
		}
	}
}

func TestWithValidator(t *testing.T) {
	prog := retLoad(RawInstruction{Op: clsLD | sizeW | modeABS})
	boom := errors.New("boom")

	t.Run("order and program", func(t *testing.T) {
		var calls []string
		mk := func(name string) Option {
			return WithValidator(func(p []RawInstruction) error {
				if len(p) != len(prog) {
					t.Errorf("%s: got %d instructions, want %d", name, len(p), len(prog))
				}
				calls = append(calls, name)
				return nil
			})
		}
		vm, err := NewRaw(prog, mk("first"), mk("second"), nil, mk("third"))
		if err != nil || vm == nil {
			t.Fatal(err)
		}
		if got := len(calls); got != 3 || calls[0] != "first" || calls[1] != "second" || calls[2] != "third" {
			t.Errorf("calls = %v, want first second third", calls)
		}
	})

	t.Run("error is returned unchanged and stops the chain", func(t *testing.T) {
		later := false
		vm, err := NewRaw(prog,
			WithValidator(func([]RawInstruction) error { return boom }),
			WithValidator(func([]RawInstruction) error { later = true; return nil }),
		)
		if err != boom || vm != nil { //nolint:errorlint // must be the very same error
			t.Errorf("got %v, %v; want the validator's error itself", vm, err)
		}
		if later {
			t.Error("a validator after the failing one ran")
		}
	})

	t.Run("nil validator", func(t *testing.T) {
		if _, err := NewRaw(prog, WithValidator(nil)); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("not run on an invalid program", func(t *testing.T) {
		ran := false
		_, err := NewRaw([]RawInstruction{{Op: 0xffff}}, WithValidator(func([]RawInstruction) error { ran = true; return nil }))
		if !errors.Is(err, bpf.ErrInvalidInstruction) || ran {
			t.Errorf("err = %v, validator ran = %v", err, ran)
		}
	})

	t.Run("runs after the context checks", func(t *testing.T) {
		ran := false
		past := retLoad(RawInstruction{Op: clsLD | sizeW | modeABS, K: 100})
		_, err := NewRaw(past, WithContext(binary.LittleEndian, 8),
			WithValidator(func([]RawInstruction) error { ran = true; return boom }))
		if !errors.Is(err, bpf.ErrInvalidInstruction) || errors.Is(err, boom) || ran {
			t.Errorf("err = %v, validator ran = %v; want the context error", err, ran)
		}
		// With a program that fits, the validator speaks.
		_, err = NewRaw(prog, WithContext(binary.LittleEndian, 8),
			WithValidator(func([]RawInstruction) error { return boom }))
		if err != boom { //nolint:errorlint // must be the very same error
			t.Errorf("err = %v, want the validator's error", err)
		}
	})

	t.Run("New", func(t *testing.T) {
		_, err := New([]Instruction{RetConstant{Val: 1}}, WithValidator(func([]RawInstruction) error { return boom }))
		if err != boom { //nolint:errorlint // must be the very same error
			t.Errorf("err = %v, want the validator's error", err)
		}
	})
}
