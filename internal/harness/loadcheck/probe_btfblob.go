package loadcheck

import (
	"encoding/binary"

	"github.com/tehmaze/bpf/kernel"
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
func (b *btfBlob) add(name string, kind kernel.BTFKind, flag bool, vlen, sizeOrType uint32, extra ...uint32) uint32 {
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
	b.add("int", kernel.BTFInt, false, 0, 4, 1<<24|32)
	return b
}

// btfKindBlob returns the smallest valid blob with a type of the kind, and
// false for a kind that no blob can have (BTF_KIND_UNKN). It is the approach
// of libbpf's feature probes: an integer, and the type under test built on
// it.
func btfKindBlob(k kernel.BTFKind) ([]byte, bool) {
	b := btfBase()
	switch k {
	case kernel.BTFInt:
	case kernel.BTFPtr:
		b.add("", kernel.BTFPtr, false, 0, 1)
	case kernel.BTFArray:
		// struct btf_array: type, index_type, nelems.
		b.add("", kernel.BTFArray, false, 0, 0, 1, 1, 2)
	case kernel.BTFStruct, kernel.BTFUnion:
		// One member: name, type, bit offset.
		b.add("s", k, false, 1, 4, b.name("a"), 1, 0)
	case kernel.BTFEnum:
		b.add("e", kernel.BTFEnum, false, 1, 4, b.name("A"), 0)
	case kernel.BTFFwd:
		b.add("fwd", kernel.BTFFwd, false, 0, 0)
	case kernel.BTFTypedef:
		b.add("t", kernel.BTFTypedef, false, 0, 1)
	case kernel.BTFVolatile, kernel.BTFConst, kernel.BTFRestrict:
		b.add("", k, false, 0, 1)
	case kernel.BTFFunc:
		proto := b.add("", kernel.BTFFuncProto, false, 0, 0) // void f(void)
		b.add("f", kernel.BTFFunc, false, 0, proto)          // vlen is the linkage: static
	case kernel.BTFFuncProto:
		b.add("", kernel.BTFFuncProto, false, 0, 0)
	case kernel.BTFVar:
		b.add("v", kernel.BTFVar, false, 0, 1, 0) // linkage: static
	case kernel.BTFDatasec:
		v := b.add("v", kernel.BTFVar, false, 0, 1, 0)
		// struct btf_var_secinfo: type, offset, size.
		b.add(".data", kernel.BTFDatasec, false, 1, 4, v, 0, 4)
	case kernel.BTFFloat:
		b.add("float", kernel.BTFFloat, false, 0, 4)
	case kernel.BTFDeclTag:
		v := b.add("v", kernel.BTFVar, false, 0, 1, 0)
		b.add("tag", kernel.BTFDeclTag, false, 0, v, ^uint32(0)) // component_idx -1: the variable itself
	case kernel.BTFTypeTag:
		tag := b.add("tag", kernel.BTFTypeTag, false, 0, 1)
		b.add("", kernel.BTFPtr, false, 0, tag)
	case kernel.BTFEnum64:
		// struct btf_enum64: name, val_lo32, val_hi32.
		b.add("e", kernel.BTFEnum64, false, 1, 8, b.name("A"), 0, 1)
	case kernel.BTFLocParam:
		b.locParam()
	case kernel.BTFLocProto:
		b.add("", kernel.BTFLocProto, false, 1, 0, b.locParam())
	case kernel.BTFLocSec:
		// A location of void f(void): the location prototype has as many
		// parameters as the function, so none.
		proto := b.add("", kernel.BTFFuncProto, false, 0, 0)
		fn := b.add("f", kernel.BTFFunc, false, 0, proto)
		loc := b.add("", kernel.BTFLocProto, false, 0, 0)
		// struct btf_loc: func, loc_proto, offset.
		b.add("inline.text", kernel.BTFLocSec, false, 1, 0, fn, loc, 0)
	default:
		return nil, false
	}
	return b.bytes(), true
}

// locParam adds a location parameter of 4 bytes that is in register 0 and
// returns its ID: the flags of struct btf_loc_param (BTF_LOC_PARAM_REG) and
// one value, the number of the register.
func (b *btfBlob) locParam() uint32 {
	return b.add("", kernel.BTFLocParam, false, 1, 4, 0x8, 0)
}

// btfBareKindBlob returns a blob with the integer and one bare type of the
// kind: no name, no members, size 0. It is for kinds the probe has no layout
// for, which a newer refresh of the tables can add. A kernel without the kind
// refuses any type of it in its first check of the type's header, with
// "Invalid kind" in the log, before it looks at the layout. A kernel older
// than 5.13 has 4 bits for the kind and says "Invalid btf_info" for one above
// 15. A kernel with the kind may refuse the bare type for its shape, which
// proves nothing.
func btfBareKindBlob(k kernel.BTFKind) []byte {
	b := btfBase()
	b.add("", k, false, 0, 0)
	return b.bytes()
}
