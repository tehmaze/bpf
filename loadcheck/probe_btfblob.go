package loadcheck

import (
	"encoding/binary"

	"github.com/tehmaze/bpf/features"
)

// btfBlob builds the minimal BTF blobs that the BTF kind probes load: a
// header, a few types and a string table, in native byte order.
type btfBlob struct {
	types   []byte
	strs    []byte
	nameOff map[string]uint32
	n       uint32 // types so far; the first has id 1
}

func newBTFBlob() *btfBlob {
	return &btfBlob{strs: []byte{0}, nameOff: map[string]uint32{"": 0}}
}

// name adds a string and returns its offset.
func (b *btfBlob) name(s string) uint32 {
	if off, ok := b.nameOff[s]; ok {
		return off
	}
	off := uint32(len(b.strs))
	b.strs = append(append(b.strs, s...), 0)
	b.nameOff[s] = off
	return off
}

// add appends a type: struct btf_type (name, info, size or type) and the
// words that follow it. It returns the id of the type.
func (b *btfBlob) add(name string, kind features.BTFKind, flag bool, vlen, sizeOrType uint32, extra ...uint32) uint32 {
	info := uint32(kind)<<24 | vlen
	if flag {
		info |= 1 << 31
	}
	for _, w := range append([]uint32{b.name(name), info, sizeOrType}, extra...) {
		b.types = binary.NativeEndian.AppendUint32(b.types, w)
	}
	b.n++
	return b.n
}

// bytes returns the finished blob.
func (b *btfBlob) bytes() []byte {
	const hdrLen = 24
	out := make([]byte, 0, hdrLen+len(b.types)+len(b.strs))
	out = binary.NativeEndian.AppendUint16(out, 0xeB9F) // magic
	out = append(out, 1, 0)                             // version, flags
	out = binary.NativeEndian.AppendUint32(out, hdrLen)
	out = binary.NativeEndian.AppendUint32(out, 0) // type_off
	out = binary.NativeEndian.AppendUint32(out, uint32(len(b.types)))
	out = binary.NativeEndian.AppendUint32(out, uint32(len(b.types))) // str_off
	out = binary.NativeEndian.AppendUint32(out, uint32(len(b.strs)))
	out = append(out, b.types...)
	return append(out, b.strs...)
}

// btfBase returns a blob with a 32-bit integer, type 1.
func btfBase() *btfBlob {
	b := newBTFBlob()
	// BTF_INT_SIGNED is bit 0 of the encoding, which sits in the top byte;
	// 32 bits.
	b.add("int", features.BTFInt, false, 0, 4, 1<<24|32)
	return b
}

// btfKindBlob returns the smallest valid blob with a type of the kind, and
// false for a kind that no blob can have (BTF_KIND_UNKN). It is the approach
// of libbpf's feature probes: an integer, and the type under test built on
// it.
func btfKindBlob(k features.BTFKind) ([]byte, bool) {
	b := btfBase()
	switch k {
	case features.BTFInt:
	case features.BTFPtr:
		b.add("", features.BTFPtr, false, 0, 1)
	case features.BTFArray:
		// struct btf_array: type, index_type, nelems.
		b.add("", features.BTFArray, false, 0, 0, 1, 1, 2)
	case features.BTFStruct, features.BTFUnion:
		// One member: name, type, bit offset.
		b.add("s", k, false, 1, 4, b.name("a"), 1, 0)
	case features.BTFEnum:
		b.add("e", features.BTFEnum, false, 1, 4, b.name("A"), 0)
	case features.BTFFwd:
		b.add("fwd", features.BTFFwd, false, 0, 0)
	case features.BTFTypedef:
		b.add("t", features.BTFTypedef, false, 0, 1)
	case features.BTFVolatile, features.BTFConst, features.BTFRestrict:
		b.add("", k, false, 0, 1)
	case features.BTFFunc:
		proto := b.add("", features.BTFFuncProto, false, 0, 0) // void f(void)
		b.add("f", features.BTFFunc, false, 0, proto)          // vlen is the linkage: static
	case features.BTFFuncProto:
		b.add("", features.BTFFuncProto, false, 0, 0)
	case features.BTFVar:
		b.add("v", features.BTFVar, false, 0, 1, 0) // linkage: static
	case features.BTFDatasec:
		v := b.add("v", features.BTFVar, false, 0, 1, 0)
		// struct btf_var_secinfo: type, offset, size.
		b.add(".data", features.BTFDatasec, false, 1, 4, v, 0, 4)
	case features.BTFFloat:
		b.add("float", features.BTFFloat, false, 0, 4)
	case features.BTFDeclTag:
		v := b.add("v", features.BTFVar, false, 0, 1, 0)
		b.add("tag", features.BTFDeclTag, false, 0, v, ^uint32(0)) // component_idx -1: the variable itself
	case features.BTFTypeTag:
		tag := b.add("tag", features.BTFTypeTag, false, 0, 1)
		b.add("", features.BTFPtr, false, 0, tag)
	case features.BTFEnum64:
		// struct btf_enum64: name, val_lo32, val_hi32.
		b.add("e", features.BTFEnum64, false, 1, 8, b.name("A"), 0, 1)
	default:
		return nil, false
	}
	return b.bytes(), true
}
