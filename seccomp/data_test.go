package seccomp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
)

func TestDataMarshal(t *testing.T) {
	d := Data{
		NR: -1, Arch: 0xc00000b7, InstructionPointer: 0x0102030405060708,
		Args: [6]uint64{1, 2, 3, 4, 5, 0xfffffffffffffffe},
	}
	le := d.Marshal(binary.LittleEndian)
	if len(le) != DataSize {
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

func TestDataUnmarshal(t *testing.T) {
	d := Data{
		NR: -1, Arch: 0xc00000b7, InstructionPointer: 0x0102030405060708,
		Args: [6]uint64{1, 2, 3, 4, 5, 0xfffffffffffffffe},
	}
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian, binary.NativeEndian} {
		var got Data
		if err := got.Unmarshal(d.Marshal(order), order); err != nil {
			t.Fatal(err)
		}
		if got != d {
			t.Errorf("%v round trip: got %+v, want %+v", order, got, d)
		}
	}
	var got Data
	for _, n := range []int{0, 63, 65, 128} {
		if err := got.Unmarshal(make([]byte, n), binary.LittleEndian); !errors.Is(err, bpf.ErrShortBuffer) {
			t.Errorf("len %d: err = %v, want bpf.ErrShortBuffer", n, err)
		}
	}
}

func FuzzDataRoundTrip(f *testing.F) {
	f.Add(make([]byte, 64), true)
	f.Add(bytes.Repeat([]byte{0xff}, 64), false)
	f.Fuzz(func(t *testing.T, b []byte, big bool) {
		var order binary.ByteOrder = binary.LittleEndian
		if big {
			order = binary.BigEndian
		}
		var d Data
		err := d.Unmarshal(b, order)
		if len(b) != DataSize {
			if !errors.Is(err, bpf.ErrShortBuffer) {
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
