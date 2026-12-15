package cbpf

import (
	"encoding/binary"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
)

// FuzzDecodeRun feeds arbitrary bytes through Decode, NewRaw (plain, with
// metadata and over a fixed context in both byte orders) and RunMeta, without filtering for validity. The
// API must never panic; every error must wrap one of the package sentinels.
func FuzzDecodeRun(f *testing.F) {
	f.Add([]byte{0x28, 0, 0, 0, 0, 0, 0, 0x0c, 6, 0, 0, 0, 0xff, 0xff, 0, 0}, []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}, uint32(10), uint32(0xdeadbeef), int64(14), false)
	f.Add(Encode(tcpPort80, binary.LittleEndian), benchPacket, uint32(54), uint32(3), int64(math.MaxInt64-3), true)
	f.Add([]byte{0, 0, 0, 0, 0xf4, 0xff, 0xff, 0xff, 6, 0, 0, 0, 0, 0, 0, 0}, []byte{}, uint32(0), uint32(1<<31), int64(-1), false)
	f.Fuzz(func(t *testing.T, b, pkt []byte, wireLen, seed uint32, netOff int64, big bool) {
		var order binary.ByteOrder = binary.LittleEndian
		if big {
			order = binary.BigEndian
		}
		raw, err := Decode(b, order)
		if err != nil {
			if !errors.Is(err, bpf.ErrShortBuffer) {
				t.Fatalf("Decode error %v does not wrap bpf.ErrShortBuffer", err)
			}
			raw, _ = Decode(b[:len(b)/8*8], order)
		}
		md := Metadata{
			Protocol: uint16(seed), PktType: uint8(seed >> 3), IfIndex: seed & 1, Mark: seed * 3, Queue: uint16(seed >> 5),
			HAType: uint16(seed >> 7), RXHash: seed * 5, CPU: seed >> 9, VLANTag: uint16(seed >> 11),
			VLANPresent: seed&2 != 0, VLANProto: uint16(seed >> 13), PayloadOffset: (seed & 0x10) * (seed & 1),
			NetworkOffset: int(netOff), HasNetworkOffset: seed&4 != 0,
		}
		check := func(vm *VM, err error) {
			if err != nil {
				if !errors.Is(err, bpf.ErrInvalidInstruction) && !errors.Is(err, bpf.ErrInvalidProgram) {
					t.Fatalf("NewRaw error %v wraps no sentinel", err)
				}
				return
			}
			for _, m := range []*Metadata{nil, &md} {
				if _, err := vm.RunMeta(pkt, wireLen, m); err != nil &&
					!errors.Is(err, bpf.ErrShortBuffer) && !errors.Is(err, bpf.ErrInvalidInstruction) {
					t.Fatalf("RunMeta error %v wraps no sentinel", err)
				}
			}
			// Results are irrelevant here: fuzzing only looks for panics.
			_, _ = vm.Run(pkt)
		}
		vm, err := NewRaw(raw)
		check(vm, err)
		vm, err = NewRaw(raw, WithMetadata(&md))
		check(vm, err)
		for _, o := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
			if len(pkt) > 0 {
				vm, err = NewRaw(raw, WithContext(o, uint32(len(pkt))))
				check(vm, err)
			}
		}
	})
}

// FuzzParseDD checks that ParseDD never panics on arbitrary text and that
// every failure wraps ErrInvalidInstruction.
func FuzzParseDD(f *testing.F) {
	f.Add("{ 0x28, 0, 0, 0x0000000c },\n{ 0x6, 0, 0, 0x00000000 },\n")
	f.Add("// c\n# c\n\n{0x1,2,3,4}")
	f.Add("{ 0x1ffff, 0, 0, 0 }")
	f.Add("{ ,,, }")
	f.Add("{}")
	f.Add(strings.Repeat("{ 1, 2, 3, 4 },\n", 3) + "{")
	f.Fuzz(func(t *testing.T, s string) {
		prog, err := ParseDD(strings.NewReader(s))
		if err != nil {
			if !errors.Is(err, bpf.ErrInvalidInstruction) {
				t.Fatalf("ParseDD error %v wraps no sentinel", err)
			}
			return
		}
		// Anything accepted must round-trip through the codec.
		back, err := Decode(Encode(prog, binary.BigEndian), binary.BigEndian)
		if err != nil || len(back) != len(prog) {
			t.Fatalf("round trip: %v", err)
		}
	})
}

// TestParseDDLongLine: a line longer than the scanner buffer used to surface
// bufio.ErrTooLong, which wraps none of the package sentinels.
func TestParseDDLongLine(t *testing.T) {
	_, err := ParseDD(strings.NewReader("{ " + strings.Repeat("0", 1<<20) + ", 0, 0, 0 },"))
	if !errors.Is(err, bpf.ErrInvalidInstruction) {
		t.Fatalf("err = %v, want bpf.ErrInvalidInstruction", err)
	}
}

// TestNilOption: a nil Option is ignored, as in package ebpf.
func TestNilOption(t *testing.T) {
	if _, err := NewRaw(tcpPort80, nil); err != nil {
		t.Fatal(err)
	}
}

// TestPayloadOffsetHugeNetworkOffset: NetworkOffset near MaxInt used to
// overflow the header bounds checks of the SKF_AD_PAY_OFFSET dissector and
// panic on the slice expression.
func TestPayloadOffsetHugeNetworkOffset(t *testing.T) {
	prog := []RawInstruction{
		{Op: clsLD | sizeW | modeABS, K: 0xfffff000 + skfAdPayOffset},
		{Op: clsRET | retA},
	}
	for _, proto := range []uint16{0x8100, 0x0800, 0x86dd} {
		vm, err := NewRaw(prog)
		if err != nil {
			t.Fatal(err)
		}
		for _, off := range []int{math.MaxInt, math.MaxInt - 3, math.MaxInt - 19, math.MaxInt - 39, len(benchPacket) + 1} {
			md := Metadata{HasNetworkOffset: true, NetworkOffset: off, Protocol: proto}
			if got, err := vm.RunMeta(benchPacket, 0, &md); err != nil || got != 0 {
				t.Errorf("proto %#x offset %d: got %d, %v; want 0", proto, off, got, err)
			}
		}
	}
}
