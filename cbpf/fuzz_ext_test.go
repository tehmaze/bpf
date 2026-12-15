package cbpf

import (
	"encoding/binary"
	"testing"
)

// refNlaFind is a deliberately naive re-implementation of nla_find over
// pkt[start:end], written with a remaining-length counter like the kernel's
// macro rather than the index arithmetic of nlaFind.
func refNlaFind(pkt []byte, start, end int, typ uint32) uint32 {
	rem := end - start
	pos := start
	for rem >= 4 {
		l := int(binary.NativeEndian.Uint16(pkt[pos:]))
		if l < 4 || l > rem {
			break
		}
		if uint32(binary.NativeEndian.Uint16(pkt[pos+2:]))&0x3fff == typ {
			return uint32(pos)
		}
		tot := (l + 3) / 4 * 4
		rem -= tot
		pos += tot
	}
	return 0
}

// FuzzNlattr checks the netlink attribute search against the naive
// reference above and that results always point at a well-formed attribute.
func FuzzNlattr(f *testing.F) {
	f.Add([]byte{0xff, 0xff, 4, 0, 2, 0, 4, 0, 3, 0}, uint32(2), uint32(3), false)
	f.Add([]byte{0xff, 0xff, 12, 0, 1, 0, 4, 0, 2, 0, 4, 0, 3, 0}, uint32(2), uint32(3), true)
	f.Fuzz(func(t *testing.T, pkt []byte, a, x uint32, nest bool) {
		got := nlattr(pkt, a, x, nest)
		var want uint32
		if len(pkt) >= 4 && uint64(a) <= uint64(len(pkt))-4 {
			start, end := int(a), len(pkt)
			ok := true
			if nest {
				l := int(binary.NativeEndian.Uint16(pkt[start:]))
				if l < 4 || l > end-start {
					ok = false
				} else {
					start, end = start+4, start+l
				}
			}
			if ok {
				want = refNlaFind(pkt, start, end, x)
			}
		}
		if got != want {
			t.Fatalf("nlattr(%x, %d, %d, %v) = %d, want %d", pkt, a, x, nest, got, want)
		}
	})
}

// FuzzAncillary runs arbitrary valid programs, which may use any ancillary
// load and negative offsets, with arbitrary metadata and packets. It checks
// that nothing panics and that results are deterministic.
func FuzzAncillary(f *testing.F) {
	f.Add([]byte{0, 0, 0, 0, 0xc0, 0xff, 0xff, 0xff, 6, 0, 0, 0, 0, 0, 0, 0}, []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}, uint32(5))
	f.Fuzz(func(t *testing.T, progBytes, pkt []byte, seed uint32) {
		if len(progBytes) > 8*64 {
			progBytes = progBytes[:8*64]
		}
		progBytes = progBytes[:len(progBytes)/8*8]
		prog, err := Decode(progBytes, binary.LittleEndian)
		if err != nil {
			t.Fatal(err)
		}
		vm, err := NewRaw(prog)
		if err != nil {
			return
		}
		md := Metadata{
			Protocol: uint16(seed), PktType: uint8(seed >> 3), IfIndex: seed & 1, Mark: seed * 3, Queue: uint16(seed >> 5),
			HAType: uint16(seed >> 7), RXHash: seed * 5, CPU: seed >> 9, VLANTag: uint16(seed >> 11),
			VLANPresent: seed&2 != 0, VLANProto: uint16(seed >> 13), PayloadOffset: seed & 0x10 * (seed & 1),
			NetworkOffset: int(seed>>17) % 64, HasNetworkOffset: seed&4 != 0,
			Rand: func() uint32 { return seed },
		}
		a, err1 := vm.RunMeta(pkt, uint32(len(pkt)), &md)
		b, err2 := vm.RunMeta(pkt, uint32(len(pkt)), &md)
		if a != b || err1 != nil || err2 != nil {
			t.Fatalf("non-deterministic: %d, %d, %v, %v", a, b, err1, err2)
		}
	})
}
