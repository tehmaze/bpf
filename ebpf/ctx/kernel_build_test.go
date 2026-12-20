package ctx

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/tehmaze/bpf/ebpf/btf"
)

// specBuilder assembles a little-endian BTF blob by hand. Type IDs are in the
// order the methods are called, starting at 1.
type specBuilder struct {
	strs  bytes.Buffer
	types bytes.Buffer
	n     uint32
}

func newSpecBuilder() *specBuilder {
	b := &specBuilder{}
	b.strs.WriteByte(0)
	return b
}

func (b *specBuilder) str(s string) uint32 {
	if s == "" {
		return 0
	}
	off := uint32(b.strs.Len())
	b.strs.WriteString(s)
	b.strs.WriteByte(0)
	return off
}

func (b *specBuilder) add(kind btf.Kind, name string, flag bool, vlen, sizeType uint32, extra ...uint32) uint32 {
	info := uint32(kind)<<24 | vlen
	if flag {
		info |= 1 << 31
	}
	for _, v := range append([]uint32{b.str(name), info, sizeType}, extra...) {
		_ = binary.Write(&b.types, binary.LittleEndian, v)
	}
	b.n++
	return b.n
}

func (b *specBuilder) int(name string, size uint32) uint32 {
	return b.add(btf.KindInt, name, false, 0, size, size*8)
}

func (b *specBuilder) ref(kind btf.Kind, name string, to uint32) uint32 {
	return b.add(kind, name, false, 0, to)
}

func (b *specBuilder) ptr(to uint32) uint32 { return b.ref(btf.KindPtr, "", to) }

func (b *specBuilder) array(elem, index, n uint32) uint32 {
	return b.add(btf.KindArray, "", false, 0, 0, elem, index, n)
}

// member is a struct member: its name, type and bit offset, and the width in
// bits when it is a bitfield.
type member struct {
	name string
	typ  uint32
	bit  uint32
	bits uint32
}

func (b *specBuilder) compound(kind btf.Kind, name string, size uint32, ms ...member) uint32 {
	var extra []uint32
	flag := false
	for _, m := range ms {
		flag = flag || m.bits != 0
	}
	for _, m := range ms {
		off := m.bit
		if flag {
			off |= m.bits << 24
		}
		extra = append(extra, b.str(m.name), m.typ, off)
	}
	return b.add(kind, name, flag, uint32(len(ms)), size, extra...)
}

func (b *specBuilder) strct(name string, size uint32, ms ...member) uint32 {
	return b.compound(btf.KindStruct, name, size, ms...)
}

func (b *specBuilder) variable(name string, typ, linkage uint32) uint32 {
	return b.add(btf.KindVar, name, false, 0, typ, linkage)
}

// datasec places vars, given as {var, offset, size} triples.
func (b *specBuilder) datasec(name string, size uint32, vars ...[3]uint32) uint32 {
	var extra []uint32
	for _, v := range vars {
		extra = append(extra, v[0], v[1], v[2])
	}
	return b.add(btf.KindDatasec, name, false, uint32(len(vars)), size, extra...)
}

func (b *specBuilder) spec(t testing.TB) *btf.Spec {
	t.Helper()
	var out bytes.Buffer
	out.Write([]byte{0x9f, 0xeb, 1, 0})
	for _, v := range []uint32{24, 0, uint32(b.types.Len()), uint32(b.types.Len()), uint32(b.strs.Len())} {
		_ = binary.Write(&out, binary.LittleEndian, v)
	}
	out.Write(b.types.Bytes())
	out.Write(b.strs.Bytes())
	s, err := btf.Parse(out.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return s
}
