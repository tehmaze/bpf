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

	// Enums are the enumerators of an ENUM or ENUM64.
	Enums []Enumerator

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

// Enumerator is an ENUM or ENUM64 value. Value holds the bits sign-extended
// to 64 when the type is signed.
type Enumerator struct {
	Name  string
	Value uint64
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

// StringAt returns the string at offset off of the string section.
func (b *BTF) StringAt(off uint32) (string, error) {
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
		name, err := b.StringAt(nameOff)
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
		case KindEnum, KindEnum64:
			t.Size = sizeType
			step := uint32(8)
			if t.Kind == KindEnum64 {
				step = 12
			}
			for i := uint32(0); i < t.Vlen; i++ {
				e := body[i*step:]
				en, err := b.StringAt(o.Uint32(e))
				if err != nil {
					return err
				}
				v := uint64(o.Uint32(e[4:]))
				switch {
				case t.Kind == KindEnum64:
					v |= uint64(o.Uint32(e[8:])) << 32
				case kindFlag:
					v = uint64(int64(int32(v)))
				}
				t.Enums = append(t.Enums, Enumerator{Name: en, Value: v})
			}
		case KindFloat:
			t.Size = sizeType
		case KindStruct, KindUnion:
			t.Size = sizeType
			for i := uint32(0); i < t.Vlen; i++ {
				m := body[i*12:]
				mn, err := b.StringAt(o.Uint32(m))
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
				pn, err := b.StringAt(o.Uint32(p))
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

// FuncInfo is one func_info record: the BTF FUNC type of the function that
// starts at InsnOff.
type FuncInfo struct {
	// InsnOff is the offset of the function's first instruction. In a record
	// of [BTFExt] it is in bytes within the ELF section; in [Func.FuncInfo]
	// it is in 8-byte instruction slots within the linked program.
	InsnOff uint32

	// TypeID is the BTF type ID of the FUNC.
	TypeID uint32
}

// LineInfo is one line_info record. The offsets are into the BTF string
// section ([BTF.StringAt]).
type LineInfo struct {
	// InsnOff is the offset of the instruction, in bytes within the ELF
	// section in [BTFExt] and in instruction slots in [Func.LineInfo].
	InsnOff uint32

	// FileNameOff is the string offset of the file name.
	FileNameOff uint32

	// LineOff is the string offset of the source line text.
	LineOff uint32

	// LineCol is the line number (upper 22 bits) and column (lower 10).
	LineCol uint32
}

// BTFExt is a parsed .BTF.ext section. The InsnOff of its records are byte
// offsets within the named ELF section.
type BTFExt struct {
	// Funcs and Lines are the func_info and line_info records by section
	// name.
	Funcs map[string][]FuncInfo
	Lines map[string][]LineInfo

	// Core are the CO-RE relocation records.
	Core []CoreRelo
}

// extOrder returns the byte order of a .BTF.ext section and its header
// length.
func extOrder(ext []byte) (binary.ByteOrder, uint32, error) {
	if len(ext) < 24 {
		return nil, 0, fmt.Errorf("%w: .BTF.ext header of %d bytes", ErrMalformedBTF, len(ext))
	}
	var o binary.ByteOrder
	switch {
	case binary.LittleEndian.Uint16(ext) == btfMagic:
		o = binary.LittleEndian
	case binary.BigEndian.Uint16(ext) == btfMagic:
		o = binary.BigEndian
	default:
		return nil, 0, fmt.Errorf("%w: bad .BTF.ext magic", ErrMalformedBTF)
	}
	hdrLen := o.Uint32(ext[4:])
	if hdrLen < 24 || uint64(hdrLen) > uint64(len(ext)) {
		return nil, 0, fmt.Errorf("%w: .BTF.ext header length %d", ErrMalformedBTF, hdrLen)
	}
	return o, hdrLen, nil
}

// extSections walks the sections of one .BTF.ext info block: a record size
// followed by, per ELF section, a name offset, a count and the records. min
// is the smallest record size that fn can read.
func extSections(b *BTF, o binary.ByteOrder, sec []byte, min uint32, what string, fn func(section string, rec []byte)) error {
	if len(sec) == 0 {
		return nil
	}
	if len(sec) < 4 {
		return fmt.Errorf("%w: truncated %s section", ErrMalformedBTF, what)
	}
	recSize := o.Uint32(sec)
	sec = sec[4:]
	if recSize < min {
		return fmt.Errorf("%w: %s record size %d", ErrMalformedBTF, what, recSize)
	}
	for len(sec) > 0 {
		if len(sec) < 8 {
			return fmt.Errorf("%w: truncated %s header", ErrMalformedBTF, what)
		}
		name, err := b.StringAt(o.Uint32(sec))
		if err != nil {
			return err
		}
		n := uint64(o.Uint32(sec[4:]))
		sec = sec[8:]
		if n*uint64(recSize) > uint64(len(sec)) {
			return fmt.Errorf("%w: %s section %q: %d records of %d bytes, %d left", ErrMalformedBTF, what, name, n, recSize, len(sec))
		}
		for i := uint64(0); i < n; i++ {
			fn(name, sec[i*uint64(recSize):])
		}
		sec = sec[n*uint64(recSize):]
	}
	return nil
}

// ParseBTFExt parses a .BTF.ext section; btf supplies the strings.
func ParseBTFExt(ext []byte, btf *BTF) (*BTFExt, error) {
	o, hdrLen, err := extOrder(ext)
	if err != nil {
		return nil, err
	}
	out := &BTFExt{Funcs: map[string][]FuncInfo{}, Lines: map[string][]LineInfo{}}
	block := func(off, n uint32, what string) ([]byte, error) {
		b, err := section(ext, hdrLen, off, n)
		if err != nil {
			return nil, fmt.Errorf("%w: .BTF.ext %s: %w", ErrMalformedBTF, what, err)
		}
		return b, nil
	}
	sec, err := block(o.Uint32(ext[8:]), o.Uint32(ext[12:]), "func_info")
	if err != nil {
		return nil, err
	}
	err = extSections(btf, o, sec, 8, "func_info", func(name string, r []byte) {
		out.Funcs[name] = append(out.Funcs[name], FuncInfo{InsnOff: o.Uint32(r), TypeID: o.Uint32(r[4:])})
	})
	if err != nil {
		return nil, err
	}
	if sec, err = block(o.Uint32(ext[16:]), o.Uint32(ext[20:]), "line_info"); err != nil {
		return nil, err
	}
	err = extSections(btf, o, sec, 16, "line_info", func(name string, r []byte) {
		out.Lines[name] = append(out.Lines[name], LineInfo{InsnOff: o.Uint32(r), FileNameOff: o.Uint32(r[4:]), LineOff: o.Uint32(r[8:]), LineCol: o.Uint32(r[12:])})
	})
	if err != nil {
		return nil, err
	}
	if hdrLen < 32 { // no core_relo fields
		return out, nil
	}
	if sec, err = block(o.Uint32(ext[24:]), o.Uint32(ext[28:]), "core_relo"); err != nil {
		return nil, err
	}
	var bad error
	err = extSections(btf, o, sec, 16, "core_relo", func(name string, r []byte) {
		acc, err := btf.StringAt(o.Uint32(r[8:]))
		if err != nil && bad == nil {
			bad = err
		}
		out.Core = append(out.Core, CoreRelo{Section: name, InsnOff: o.Uint32(r), TypeID: o.Uint32(r[4:]), Access: acc, Kind: o.Uint32(r[12:])})
	})
	if err == nil {
		err = bad
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ParseCoreRelos returns the CO-RE relocation records of a .BTF.ext section;
// btf supplies the strings.
func ParseCoreRelos(ext []byte, btf *BTF) ([]CoreRelo, error) {
	e, err := ParseBTFExt(ext, btf)
	if err != nil {
		return nil, err
	}
	return e.Core, nil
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
