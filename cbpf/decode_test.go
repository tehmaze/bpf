package cbpf

import (
	"encoding/binary"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
)

func TestDecodeEncode(t *testing.T) {
	prog := []RawInstruction{{Op: 0x28, K: 12}, {Op: 0x15, Jt: 1, Jf: 2, K: 0x86dd}, {Op: 0x06, K: 0xffffffff}}
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		b := Encode(prog, order)
		if len(b) != 24 {
			t.Fatalf("len = %d", len(b))
		}
		got, err := Decode(b, order)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, prog) {
			t.Errorf("%v: got %v, want %v", order, got, prog)
		}
	}
	// Byte-exact layout, big endian.
	want := []byte{0x00, 0x28, 0, 0, 0, 0, 0, 12}
	if got := Encode(prog[:1], binary.BigEndian); !reflect.DeepEqual(got, want) {
		t.Errorf("layout = %x, want %x", got, want)
	}
	// Byte-exact layout, little endian: jt/jf are single bytes in both.
	want = []byte{0x15, 0x00, 1, 2, 0xdd, 0x86, 0, 0}
	if got := Encode(prog[1:2], binary.LittleEndian); !reflect.DeepEqual(got, want) {
		t.Errorf("layout = %x, want %x", got, want)
	}
}

func TestDecodeShort(t *testing.T) {
	for _, n := range []int{1, 7, 9, 15} {
		_, err := Decode(make([]byte, n), binary.LittleEndian)
		if !errors.Is(err, bpf.ErrShortBuffer) {
			t.Errorf("len %d: err = %v, want bpf.ErrShortBuffer", n, err)
		}
	}
	got, err := Decode(nil, binary.LittleEndian)
	if err != nil || len(got) != 0 {
		t.Errorf("empty = %v, %v", got, err)
	}
}

func TestParseDD(t *testing.T) {
	in := `
{ 0x28, 0, 0, 0x0000000c },
{ 0x15, 0, 8, 0x000086dd },
// comment
{ 0x30, 0, 0, 0x00000014 },
{ 0x6, 0, 0, 0x00040000 },
{ 0x6, 0, 0, 0 },
`
	got, err := ParseDD(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	want := []RawInstruction{
		{Op: 0x28, K: 0xc}, {Op: 0x15, Jf: 8, K: 0x86dd}, {Op: 0x30, K: 0x14},
		{Op: 6, K: 0x40000}, {Op: 6},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestParseDDErrors(t *testing.T) {
	for _, in := range []string{
		"4\n",
		"{ 0x28, 0, 0 },",
		"{ 0x28, 0, 0, 0, 0 },",
		"{ 0x28, 0, 0, zz },",
		"{ 0x28, 256, 0, 0 },",
		"{ 0x10000, 0, 0, 0 },",
		"{ 0x28, 0, 0, 0x100000000 },",
		"{ 0x28, 0, 0, -1 },",
	} {
		_, err := ParseDD(strings.NewReader(in))
		if !errors.Is(err, bpf.ErrInvalidInstruction) {
			t.Errorf("%q: err = %v, want bpf.ErrInvalidInstruction", in, err)
		}
	}
}
