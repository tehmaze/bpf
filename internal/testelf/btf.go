package testelf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// ErrMalformedBTF is wrapped by the errors that report a .BTF or .BTF.ext
// section that cannot be parsed.
var ErrMalformedBTF = errors.New("testelf: malformed BTF")

// btfMagic is the magic number of .BTF and .BTF.ext headers; its byte order
// in the section tells the byte order of the data.
const btfMagic = 0xeB9F

// Kind is a BTF type kind.
type Kind uint8

// The BTF kinds.
const (
	KindVoid Kind = iota
	KindInt
	KindPtr
	KindArray
	KindStruct
	KindUnion
	KindEnum
	KindFwd
	KindTypedef
	KindVolatile
	KindConst
	KindRestrict
	KindFunc
	KindFuncProto
	KindVar
	KindDatasec
	KindFloat
	KindDeclTag
	KindTypeTag
	KindEnum64
)

var kindNames = [...]string{
	"VOID", "INT", "PTR", "ARRAY", "STRUCT", "UNION", "ENUM", "FWD", "TYPEDEF",
	"VOLATILE", "CONST", "RESTRICT", "FUNC", "FUNC_PROTO", "VAR", "DATASEC",
	"FLOAT", "DECL_TAG", "TYPE_TAG", "ENUM64",
}

// String returns the kind's name as bpftool prints it, such as "FUNC_PROTO".
func (k Kind) String() string {
	if int(k) < len(kindNames) {
		return kindNames[k]
	}
	return fmt.Sprintf("KIND(%d)", uint8(k))
}

// Linkage values of FUNC and VAR types.
const (
	LinkageStatic = 0
	LinkageGlobal = 1
	LinkageExtern = 2
)

// Type is one BTF type. Which fields are meaningful depends on Kind.
type Type struct {
	// ID is the type's index in [BTF.Types]; 0 is void.
	ID uint32

	Kind Kind

	// Name is the type's name; empty for anonymous types.
	Name string

	// Size is the size in bytes of INT, STRUCT, UNION, ENUM, ENUM64, FLOAT
	// and DATASEC types.
	Size uint32

	// Ref is the referenced type of PTR, TYPEDEF, VOLATILE, CONST, RESTRICT,
	// TYPE_TAG, FUNC (its FUNC_PROTO), VAR, DECL_TAG, and the element type of
	// ARRAY and the return type of FUNC_PROTO.
	Ref uint32

	// IndexType and Nelems describe an ARRAY.
	IndexType uint32
	Nelems    uint32

	// Linkage is [LinkageStatic], [LinkageGlobal] or [LinkageExtern] for FUNC
	// and VAR types.
	Linkage uint32

	// CompIdx is the component index of a DECL_TAG: -1 for the whole object.
	CompIdx int32

	// Encoding, Offset and Bits are the INT encoding flags, bit offset and
	// bit width.
	Encoding uint32
	Offset   uint32
	Bits     uint32

	// Members are the members of a STRUCT or UNION.
	Members []Member

	// Params are the parameters of a FUNC_PROTO.
	Params []Param

	// Secs are the variables and functions of a DATASEC.
	Secs []SecInfo

	// Vlen is the length of the variable-sized part (members, enumerators,
	// parameters, sections entries) as recorded in the type.
	Vlen uint32
}

// Member is a STRUCT or UNION member.
type Member struct {
	Name string
	Type uint32

	// Offset is in bits (the bitfield size, if any, is in the top byte of
	// the raw value and is not kept).
	Offset uint32
}

// Param is a FUNC_PROTO parameter.
type Param struct {
	Name string
	Type uint32
}

// SecInfo is an entry of a DATASEC.
type SecInfo struct {
	Type   uint32
	Offset uint32
	Size   uint32
}

// BTF is a parsed .BTF section.
type BTF struct {
	// Types are the types by ID; Types[0] is void.
	Types []Type

	// Order is the byte order the section was written in.
	Order binary.ByteOrder

	strs []byte
}

// ParseBTF parses a .BTF section. The byte order is taken from the header's
// magic. Every kind is parsed or skipped by its size; unknown kinds fail.
func ParseBTF(data []byte) (*BTF, error) {
	if len(data) < 24 {
		return nil, fmt.Errorf("%w: header of %d bytes", ErrMalformedBTF, len(data))
	}
	var order binary.ByteOrder
	switch {
	case binary.LittleEndian.Uint16(data) == btfMagic:
		order = binary.LittleEndian
	case binary.BigEndian.Uint16(data) == btfMagic:
		order = binary.BigEndian
	default:
		return nil, fmt.Errorf("%w: bad magic %#04x", ErrMalformedBTF, binary.LittleEndian.Uint16(data))
	}
	hdrLen := order.Uint32(data[4:])
	typeOff, typeLen := order.Uint32(data[8:]), order.Uint32(data[12:])
	strOff, strLen := order.Uint32(data[16:]), order.Uint32(data[20:])
	if hdrLen < 24 || uint64(hdrLen) > uint64(len(data)) {
		return nil, fmt.Errorf("%w: header length %d", ErrMalformedBTF, hdrLen)
	}
	typeSec, err := section(data, hdrLen, typeOff, typeLen)
	if err != nil {
		return nil, fmt.Errorf("%w: type section: %w", ErrMalformedBTF, err)
	}
	strSec, err := section(data, hdrLen, strOff, strLen)
	if err != nil {
		return nil, fmt.Errorf("%w: string section: %w", ErrMalformedBTF, err)
	}
	b := &BTF{Order: order, strs: strSec, Types: []Type{{}}}
	if err := b.parseTypes(typeSec); err != nil {
		return nil, err
	}
	return b, nil
}

// section slices [hdr+off, hdr+off+n) out of data.
func section(data []byte, hdr, off, n uint32) ([]byte, error) {
	start := uint64(hdr) + uint64(off)
	end := start + uint64(n)
	if end > uint64(len(data)) {
		return nil, fmt.Errorf("range %d..%d outside %d bytes", start, end, len(data))
	}
	return data[start:end], nil
}

// str returns the string at off in the string section.
func (b *BTF) str(off uint32) (string, error) {
	if uint64(off) >= uint64(len(b.strs)) {
		return "", fmt.Errorf("%w: string offset %d outside %d bytes", ErrMalformedBTF, off, len(b.strs))
	}
	s := b.strs[off:]
	for i, c := range s {
		if c == 0 {
			return string(s[:i]), nil
		}
	}
	return "", fmt.Errorf("%w: unterminated string at %d", ErrMalformedBTF, off)
}

func (b *BTF) parseTypes(sec []byte) error {
	o := b.Order
	for len(sec) > 0 {
		if len(sec) < 12 {
			return fmt.Errorf("%w: truncated type %d", ErrMalformedBTF, len(b.Types))
		}
		nameOff, info, sizeType := o.Uint32(sec), o.Uint32(sec[4:]), o.Uint32(sec[8:])
		sec = sec[12:]
		t := Type{ID: uint32(len(b.Types)), Kind: Kind(info >> 24 & 0x1f), Vlen: info & 0xffff}
		name, err := b.str(nameOff)
		if err != nil {
			return err
		}
		t.Name = name
		kindFlag := info>>31 != 0

		// Bytes of the trailing part, checked before anything is allocated.
		var extra uint64
		switch t.Kind {
		case KindInt, KindVar, KindDeclTag:
			extra = 4
		case KindArray:
			extra = 12
		case KindStruct, KindUnion, KindDatasec, KindEnum64:
			extra = 12 * uint64(t.Vlen)
		case KindEnum, KindFuncProto:
			extra = 8 * uint64(t.Vlen)
		case KindPtr, KindFwd, KindTypedef, KindVolatile, KindConst, KindRestrict,
			KindFunc, KindFloat, KindTypeTag:
		default:
			return fmt.Errorf("%w: type %d has unknown kind %d", ErrMalformedBTF, t.ID, uint8(t.Kind))
		}
		if extra > uint64(len(sec)) {
			return fmt.Errorf("%w: type %d (%v) needs %d bytes, %d left", ErrMalformedBTF, t.ID, t.Kind, extra, len(sec))
		}
		body := sec[:extra]
		sec = sec[extra:]

		switch t.Kind {
		case KindInt:
			t.Size = sizeType
			v := o.Uint32(body)
			t.Encoding, t.Offset, t.Bits = v>>24&0xf, v>>16&0xff, v&0xff
		case KindEnum, KindEnum64, KindFloat:
			t.Size = sizeType
		case KindStruct, KindUnion:
			t.Size = sizeType
			for i := uint32(0); i < t.Vlen; i++ {
				m := body[i*12:]
				mn, err := b.str(o.Uint32(m))
				if err != nil {
					return err
				}
				off := o.Uint32(m[8:])
				if kindFlag {
					off &= 0xffffff
				}
				t.Members = append(t.Members, Member{Name: mn, Type: o.Uint32(m[4:]), Offset: off})
			}
		case KindPtr, KindTypedef, KindVolatile, KindConst, KindRestrict, KindFunc, KindTypeTag:
			t.Ref = sizeType
			if t.Kind == KindFunc {
				t.Linkage = t.Vlen
			}
		case KindArray:
			t.Ref, t.IndexType, t.Nelems = o.Uint32(body), o.Uint32(body[4:]), o.Uint32(body[8:])
		case KindFuncProto:
			t.Ref = sizeType
			for i := uint32(0); i < t.Vlen; i++ {
				p := body[i*8:]
				pn, err := b.str(o.Uint32(p))
				if err != nil {
					return err
				}
				t.Params = append(t.Params, Param{Name: pn, Type: o.Uint32(p[4:])})
			}
		case KindVar:
			t.Ref = sizeType
			t.Linkage = o.Uint32(body)
		case KindDatasec:
			t.Size = sizeType
			for i := uint32(0); i < t.Vlen; i++ {
				s := body[i*12:]
				t.Secs = append(t.Secs, SecInfo{Type: o.Uint32(s), Offset: o.Uint32(s[4:]), Size: o.Uint32(s[8:])})
			}
		case KindDeclTag:
			t.Ref = sizeType
			t.CompIdx = int32(o.Uint32(body))
		}
		b.Types = append(b.Types, t)
	}
	return nil
}

// Type returns the type with the given ID, or nil when it does not exist.
func (b *BTF) Type(id uint32) *Type {
	if b == nil || uint64(id) >= uint64(len(b.Types)) {
		return nil
	}
	return &b.Types[id]
}

// Strip follows TYPEDEF, VOLATILE, CONST, RESTRICT and TYPE_TAG links from id
// to the underlying type. It returns nil on a dangling reference or a cycle.
func (b *BTF) Strip(id uint32) *Type {
	for range 64 {
		t := b.Type(id)
		if t == nil {
			return nil
		}
		switch t.Kind {
		case KindTypedef, KindVolatile, KindConst, KindRestrict, KindTypeTag:
			id = t.Ref
		default:
			return t
		}
	}
	return nil
}

// Sizeof returns the size in bytes of type id, resolving typedefs and
// qualifiers, arrays and pointers (8 bytes).
func (b *BTF) Sizeof(id uint32) (uint32, error) {
	size := uint64(1)
	for range 64 {
		t := b.Strip(id)
		if t == nil {
			return 0, fmt.Errorf("%w: type %d does not resolve", ErrMalformedBTF, id)
		}
		switch t.Kind {
		case KindInt, KindStruct, KindUnion, KindEnum, KindEnum64, KindFloat:
			size *= uint64(t.Size)
		case KindPtr:
			size *= 8
		case KindArray:
			size *= uint64(t.Nelems)
			if size > 1<<32-1 {
				return 0, fmt.Errorf("type %d is larger than 4 GiB", id)
			}
			id = t.Ref
			continue
		default:
			return 0, fmt.Errorf("type %d (%v) has no size", id, t.Kind)
		}
		if size > 1<<32-1 {
			return 0, fmt.Errorf("type %d is larger than 4 GiB", id)
		}
		return uint32(size), nil
	}
	return 0, fmt.Errorf("%w: type %d nests too deeply", ErrMalformedBTF, id)
}

// DeclTags returns the strings of the DECL_TAGs that apply to the whole of
// type id, in type order.
func (b *BTF) DeclTags(id uint32) []string {
	var out []string
	for i := range b.Types {
		t := &b.Types[i]
		if t.Kind == KindDeclTag && t.Ref == id && t.CompIdx == -1 {
			out = append(out, t.Name)
		}
	}
	return out
}

// Func returns the FUNC type with the given name, or nil.
func (b *BTF) Func(name string) *Type {
	for i := range b.Types {
		t := &b.Types[i]
		if t.Kind == KindFunc && t.Name == name {
			return t
		}
	}
	return nil
}

// Datasec returns the DATASEC type with the given name, or nil.
func (b *BTF) Datasec(name string) *Type {
	for i := range b.Types {
		t := &b.Types[i]
		if t.Kind == KindDatasec && t.Name == name {
			return t
		}
	}
	return nil
}

// CoreRelo is one CO-RE relocation record of a .BTF.ext section.
type CoreRelo struct {
	// Section is the name of the ELF section the record applies to.
	Section string

	// InsnOff is the byte offset of the instruction within Section.
	InsnOff uint32

	// TypeID is the BTF type the relocation is rooted at.
	TypeID uint32

	// Access is the access string, such as "0:1".
	Access string

	// Kind is the relocation kind (bpf_core_relo_kind).
	Kind uint32
}

// ParseCoreRelos returns the CO-RE relocation records of a .BTF.ext section;
// btf supplies the strings.
func ParseCoreRelos(ext []byte, btf *BTF) ([]CoreRelo, error) {
	if len(ext) < 24 {
		return nil, fmt.Errorf("%w: .BTF.ext header of %d bytes", ErrMalformedBTF, len(ext))
	}
	var o binary.ByteOrder
	switch {
	case binary.LittleEndian.Uint16(ext) == btfMagic:
		o = binary.LittleEndian
	case binary.BigEndian.Uint16(ext) == btfMagic:
		o = binary.BigEndian
	default:
		return nil, fmt.Errorf("%w: bad .BTF.ext magic", ErrMalformedBTF)
	}
	hdrLen := o.Uint32(ext[4:])
	if hdrLen < 24 || uint64(hdrLen) > uint64(len(ext)) {
		return nil, fmt.Errorf("%w: .BTF.ext header length %d", ErrMalformedBTF, hdrLen)
	}
	if hdrLen < 32 { // no core_relo fields
		return nil, nil
	}
	sec, err := section(ext, hdrLen, o.Uint32(ext[24:]), o.Uint32(ext[28:]))
	if err != nil {
		return nil, fmt.Errorf("%w: .BTF.ext core_relo: %w", ErrMalformedBTF, err)
	}
	if len(sec) == 0 {
		return nil, nil
	}
	if len(sec) < 4 {
		return nil, fmt.Errorf("%w: truncated core_relo section", ErrMalformedBTF)
	}
	recSize := o.Uint32(sec)
	sec = sec[4:]
	if recSize < 16 {
		return nil, fmt.Errorf("%w: core_relo record size %d", ErrMalformedBTF, recSize)
	}
	var out []CoreRelo
	for len(sec) > 0 {
		if len(sec) < 8 {
			return nil, fmt.Errorf("%w: truncated core_relo header", ErrMalformedBTF)
		}
		name, err := btf.str(o.Uint32(sec))
		if err != nil {
			return nil, err
		}
		n := uint64(o.Uint32(sec[4:]))
		sec = sec[8:]
		if n*uint64(recSize) > uint64(len(sec)) {
			return nil, fmt.Errorf("%w: core_relo section %q: %d records of %d bytes, %d left", ErrMalformedBTF, name, n, recSize, len(sec))
		}
		for i := uint64(0); i < n; i++ {
			r := sec[i*uint64(recSize):]
			acc, err := btf.str(o.Uint32(r[8:]))
			if err != nil {
				return nil, err
			}
			out = append(out, CoreRelo{Section: name, InsnOff: o.Uint32(r), TypeID: o.Uint32(r[4:]), Access: acc, Kind: o.Uint32(r[12:])})
		}
		sec = sec[n*uint64(recSize):]
	}
	return out, nil
}

// String renders the type in the shape of a bpftool "format raw" header line,
// without members, for diagnostics.
func (t *Type) String() string {
	name := t.Name
	if name == "" {
		name = "(anon)"
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "[%d] %v '%s'", t.ID, t.Kind, name)
	return sb.String()
}
