package btf

import (
	"bytes"
	"encoding/binary"
)

// builder assembles a little-endian BTF blob by hand, for kinds that no
// fixture contains. Type IDs are in the order the add methods are called,
// starting at 1.
type builder struct {
	strs  bytes.Buffer
	types bytes.Buffer
	n     uint32
}

func newBuilder() *builder {
	b := &builder{}
	b.strs.WriteByte(0)
	return b
}

func (b *builder) str(s string) uint32 {
	if s == "" {
		return 0
	}
	off := uint32(b.strs.Len())
	b.strs.WriteString(s)
	b.strs.WriteByte(0)
	return off
}

func (b *builder) w(vs ...uint32) {
	for _, v := range vs {
		_ = binary.Write(&b.types, binary.LittleEndian, v)
	}
}

// add writes a type record and returns its ID.
func (b *builder) add(kind Kind, name string, flag bool, vlen, sizeType uint32, extra ...uint32) uint32 {
	info := uint32(kind)<<24 | vlen
	if flag {
		info |= 1 << 31
	}
	b.w(b.str(name), info, sizeType)
	b.w(extra...)
	b.n++
	return b.n
}

func (b *builder) int(name string, size uint32) uint32 {
	return b.add(KindInt, name, false, 0, size, size*8)
}

func (b *builder) ref(kind Kind, name string, to uint32) uint32 {
	return b.add(kind, name, false, 0, to)
}

func (b *builder) ptr(to uint32) uint32 { return b.ref(KindPtr, "", to) }

func (b *builder) array(elem, index, n uint32) uint32 {
	return b.add(KindArray, "", false, 0, 0, elem, index, n)
}

func (b *builder) compound(kind Kind, name string, size uint32, members ...[3]any) uint32 {
	var extra []uint32
	for _, m := range members {
		extra = append(extra, b.str(m[0].(string)), m[1].(uint32), m[2].(uint32))
	}
	return b.add(kind, name, false, uint32(len(members)), size, extra...)
}

// proto adds a FUNC_PROTO; params are {name, type} pairs.
func (b *builder) proto(ret uint32, params ...[2]any) uint32 {
	var extra []uint32
	for _, p := range params {
		extra = append(extra, b.str(p[0].(string)), p[1].(uint32))
	}
	return b.add(KindFuncProto, "", false, uint32(len(params)), ret, extra...)
}

func (b *builder) enum(name string, vals ...string) uint32 {
	var extra []uint32
	for i, v := range vals {
		extra = append(extra, b.str(v), uint32(i))
	}
	return b.add(KindEnum, name, false, uint32(len(vals)), 4, extra...)
}

func (b *builder) bytes() []byte {
	var out bytes.Buffer
	out.Write([]byte{0x9f, 0xeb, 1, 0})
	w := func(vs ...uint32) {
		for _, v := range vs {
			_ = binary.Write(&out, binary.LittleEndian, v)
		}
	}
	w(24, 0, uint32(b.types.Len()), uint32(b.types.Len()), uint32(b.strs.Len()))
	out.Write(b.types.Bytes())
	out.Write(b.strs.Bytes())
	return out.Bytes()
}

func (b *builder) spec(t interface {
	Helper()
	Fatal(...any)
}) *Spec {
	t.Helper()
	s, err := Parse(b.bytes())
	if err != nil {
		t.Fatal(err)
	}
	return s
}
