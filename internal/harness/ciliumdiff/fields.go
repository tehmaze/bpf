package ciliumdiff

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/tehmaze/bpf/ebpf/btf"
)

// ErrField marks a path that names no field, a value that does not fit its
// field, and a value of a kind the field cannot take.
var ErrField = errors.New("ciliumdiff: field")

// BE16, BE32 and BE64 are integers that [Fields.Encode] stores in network
// byte order. Plain integers are stored in the byte order of the object
// (little endian), which is what the interpreter and the kernel on the
// platforms that the harness runs on use.
type (
	// BE16 is a 16-bit integer in network byte order.
	BE16 uint16

	// BE32 is a 32-bit integer in network byte order.
	BE32 uint32

	// BE64 is a 64-bit integer in network byte order.
	BE64 uint64
)

// Assign sets one field. Path names it from the root of the type: members are
// separated by dots and array elements are indexed, as in
// "tuple.addr[1].port". Members of anonymous structs and unions are reached
// as if they belonged to the enclosing type, as in C. An empty path is the
// whole value.
//
// Value is one of:
//
//   - an integer of any Go kind, a bool, or [BE16], [BE32] or [BE64], for an
//     integer, bool or enum field, including bitfields;
//   - a string, for an enum field, naming the enumerator;
//   - a []byte, a [net.HardwareAddr] or a [netip.Addr], for a struct, a
//     union or an array of any type, stored from its first byte; it may not
//     be longer than the field.
type Assign struct {
	Path  string
	Value any
}

// Set returns the assignment of value to the field at path.
func Set(path string, value any) Assign { return Assign{Path: path, Value: value} }

// Fields lays out and reads back the values of the types in one BTF.
type Fields struct {
	b *btf.Spec
}

// NewFields returns the encoder and decoder for the types of b.
func NewFields(b *btf.Spec) *Fields { return &Fields{b: b} }

// Size returns the size in bytes of type id.
func (f *Fields) Size(id uint32) (uint32, error) { return f.b.Sizeof(id) }

// Encode returns a value of type id, zeroed, with the assignments applied in
// order; a later assignment of the same bytes wins. It fails with an error
// that matches [ErrField] for a path that names nothing, a value that does not
// fit, and a kind of value the field cannot take.
func (f *Fields) Encode(id uint32, assigns ...Assign) ([]byte, error) {
	size, err := f.b.Sizeof(id)
	if err != nil {
		return nil, err
	}
	out := make([]byte, size)
	for _, a := range assigns {
		if err := f.assign(out, id, a); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// slot is where a path ends: a type at a bit offset, and for a bitfield its
// width in bits.
type slot struct {
	t    *btf.Type
	bit  uint32
	bits uint32
}

func (f *Fields) assign(buf []byte, id uint32, a Assign) error {
	s, err := f.resolve(id, a.Path)
	if err != nil {
		return err
	}
	if err := f.store(buf, s, a.Value); err != nil {
		return fmt.Errorf("%w %q: %w", ErrField, a.Path, err)
	}
	return nil
}

// resolve walks path from type id.
func (f *Fields) resolve(id uint32, path string) (slot, error) {
	t := f.b.Strip(id)
	if t == nil {
		return slot{}, fmt.Errorf("%w %q: type %d does not resolve", ErrField, path, id)
	}
	s := slot{t: t}
	rest := path
	for rest != "" {
		switch rest[0] {
		case '.':
			rest = rest[1:]
			continue
		case '[':
			end := strings.IndexByte(rest, ']')
			if end < 0 {
				return slot{}, fmt.Errorf("%w %q: unterminated index", ErrField, path)
			}
			idx, err := strconv.ParseUint(rest[1:end], 0, 32)
			if err != nil {
				return slot{}, fmt.Errorf("%w %q: bad index %q", ErrField, path, rest[1:end])
			}
			if s.t.Kind != btf.KindArray {
				return slot{}, fmt.Errorf("%w %q: index into a %v", ErrField, path, s.t.Kind)
			}
			if uint32(idx) >= s.t.Nelems {
				return slot{}, fmt.Errorf("%w %q: index %d, the array has %d elements", ErrField, path, idx, s.t.Nelems)
			}
			elem := f.b.Strip(s.t.Ref)
			esize, err := f.b.Sizeof(s.t.Ref)
			if elem == nil || err != nil {
				return slot{}, fmt.Errorf("%w %q: element type does not resolve", ErrField, path)
			}
			s = slot{t: elem, bit: s.bit + uint32(idx)*esize*8}
			rest = rest[end+1:]
			continue
		}
		end := strings.IndexAny(rest, ".[")
		if end < 0 {
			end = len(rest)
		}
		name := rest[:end]
		if s.t.Kind != btf.KindStruct && s.t.Kind != btf.KindUnion {
			return slot{}, fmt.Errorf("%w %q: %q is a member of a %v", ErrField, path, name, s.t.Kind)
		}
		m, ok := f.member(s.t, name, 0)
		if !ok {
			return slot{}, fmt.Errorf("%w %q: no member %q", ErrField, path, name)
		}
		s = slot{t: m.t, bit: s.bit + m.bit, bits: m.bits}
		rest = rest[end:]
	}
	return s, nil
}

// member finds the named member of a struct or union, looking inside its
// anonymous members.
func (f *Fields) member(t *btf.Type, name string, base uint32) (slot, bool) {
	for _, m := range t.Members {
		mt := f.b.Strip(m.Type)
		if mt == nil {
			continue
		}
		if m.Name == name && name != "" {
			return slot{t: mt, bit: base + m.Offset, bits: m.BitfieldSize}, true
		}
		if m.Name == "" && (mt.Kind == btf.KindStruct || mt.Kind == btf.KindUnion) {
			if s, ok := f.member(mt, name, base+m.Offset); ok {
				return s, true
			}
		}
	}
	return slot{}, false
}

// store writes v into the slot.
func (f *Fields) store(buf []byte, s slot, v any) error {
	switch s.t.Kind {
	case btf.KindInt, btf.KindEnum, btf.KindEnum64:
		return f.storeInt(buf, s, v)
	case btf.KindStruct, btf.KindUnion, btf.KindArray:
		size, err := f.b.Sizeof(s.t.ID)
		if err != nil {
			return err
		}
		var raw []byte
		switch x := v.(type) {
		case []byte:
			raw = x
		case net.HardwareAddr:
			raw = x
		case netip.Addr:
			raw = x.AsSlice()
		default:
			return fmt.Errorf("a %v takes bytes or an address, not %T; name one of its members", s.t.Kind, v)
		}
		if uint32(len(raw)) > size {
			return fmt.Errorf("%d bytes do not fit the %d of the field", len(raw), size)
		}
		if s.bit%8 != 0 {
			return errors.New("not byte aligned")
		}
		copy(buf[s.bit/8:], raw)
		return nil
	}
	return fmt.Errorf("cannot set a field of kind %v", s.t.Kind)
}

func (f *Fields) storeInt(buf []byte, s slot, v any) error {
	size := s.t.Size
	width := size * 8
	if s.bits != 0 {
		width = s.bits
	} else if s.t.Kind == btf.KindInt && s.t.Bits != 0 {
		width = s.t.Bits
	}
	signed := s.t.Kind == btf.KindInt && s.t.Encoding&1 != 0
	if s.t.Kind == btf.KindEnum || s.t.Kind == btf.KindEnum64 {
		signed = s.t.KindFlag
	}

	var u uint64 // the bits to store
	order := binary.ByteOrder(binary.LittleEndian)
	var neg bool
	var mag uint64 // magnitude of the value
	switch x := v.(type) {
	case bool:
		if x {
			mag = 1
		}
	case string:
		found := false
		for _, e := range s.t.Enums {
			if e.Name == x {
				mag, found = e.Value, true
				break
			}
		}
		if !found {
			return fmt.Errorf("no enumerator %q", x)
		}
	case BE16:
		mag, order = uint64(x), binary.BigEndian
	case BE32:
		mag, order = uint64(x), binary.BigEndian
	case BE64:
		mag, order = uint64(x), binary.BigEndian
	default:
		var err error
		if mag, neg, err = integer(v); err != nil {
			return err
		}
	}
	switch v.(type) {
	case BE16:
		if size != 2 {
			return fmt.Errorf("a 16-bit network order value for a %d-byte field", size)
		}
	case BE32:
		if size != 4 {
			return fmt.Errorf("a 32-bit network order value for a %d-byte field", size)
		}
	case BE64:
		if size != 8 {
			return fmt.Errorf("a 64-bit network order value for a %d-byte field", size)
		}
	}
	switch {
	case neg && !signed:
		return fmt.Errorf("-%d does not fit an unsigned field", mag)
	case neg:
		if width < 64 && mag > 1<<(width-1) || width == 64 && mag > 1<<63 {
			return fmt.Errorf("-%d does not fit %d signed bits", mag, width)
		}
		u = -mag
	default:
		limit := uint64(math.MaxUint64)
		if width < 64 {
			limit = 1<<width - 1
			if signed {
				limit = 1<<(width-1) - 1
			}
		} else if signed {
			limit = math.MaxInt64
		}
		if mag > limit {
			return fmt.Errorf("%d does not fit %d bits", mag, width)
		}
		u = mag
	}

	if s.bits != 0 || s.t.Bits != 0 && s.t.Bits != size*8 {
		return putBits(buf, s.bit+s.t.Offset, width, u)
	}
	if s.bit%8 != 0 {
		return errors.New("not byte aligned")
	}
	at := s.bit / 8
	if int(at+size) > len(buf) {
		return errors.New("past the end of the value")
	}
	switch size {
	case 1:
		buf[at] = byte(u)
	case 2:
		order.PutUint16(buf[at:], uint16(u))
	case 4:
		order.PutUint32(buf[at:], uint32(u))
	case 8:
		order.PutUint64(buf[at:], u)
	default:
		return fmt.Errorf("integers of %d bytes are not supported", size)
	}
	return nil
}

// putBits stores the low width bits of u at bit offset off, little endian bit
// numbering, which is how the compiler lays out bitfields on bpfel.
func putBits(buf []byte, off, width uint32, u uint64) error {
	if uint64(off)+uint64(width) > uint64(len(buf))*8 {
		return errors.New("past the end of the value")
	}
	for i := range width {
		bit := off + i
		mask := byte(1) << (bit % 8)
		if u>>i&1 != 0 {
			buf[bit/8] |= mask
		} else {
			buf[bit/8] &^= mask
		}
	}
	return nil
}

// getBits is the reverse of putBits.
func getBits(buf []byte, off, width uint32) uint64 {
	var u uint64
	for i := range width {
		bit := off + i
		if int(bit/8) < len(buf) && buf[bit/8]>>(bit%8)&1 != 0 {
			u |= 1 << i
		}
	}
	return u
}

// integer returns the magnitude and sign of an integer of any Go kind.
func integer(v any) (mag uint64, neg bool, err error) {
	switch x := v.(type) {
	case int:
		return signedMag(int64(x))
	case int8:
		return signedMag(int64(x))
	case int16:
		return signedMag(int64(x))
	case int32:
		return signedMag(int64(x))
	case int64:
		return signedMag(x)
	case uint:
		return uint64(x), false, nil
	case uint8:
		return uint64(x), false, nil
	case uint16:
		return uint64(x), false, nil
	case uint32:
		return uint64(x), false, nil
	case uint64:
		return x, false, nil
	}
	return 0, false, fmt.Errorf("a %T is not an integer", v)
}

func signedMag(x int64) (uint64, bool, error) {
	if x < 0 {
		return uint64(-x), true, nil // -MinInt64 wraps to 1<<63, the right magnitude
	}
	return uint64(x), false, nil
}

// Leaf is one scalar of a decoded value.
type Leaf struct {
	// Path names the field the way [Assign.Path] does.
	Path string

	// Bit and Bits are the position of the leaf in the value, in bits.
	Bit, Bits uint32

	// Value is the integer, sign-extended to 64 bits for a signed field.
	// It is meaningless when Bytes is set.
	Value uint64

	// Signed says that the field is a signed integer.
	Signed bool

	// Bytes is set for a leaf that is a byte string rather than a number: an
	// array of bytes, or a union that no single member covers.
	Bytes []byte
}

// String formats the leaf as "path = value".
func (l Leaf) String() string {
	if l.Bytes != nil {
		return fmt.Sprintf("%s = %x", l.Path, l.Bytes)
	}
	if l.Signed {
		return fmt.Sprintf("%s = %d", l.Path, int64(l.Value))
	}
	if l.Value > 9 {
		return fmt.Sprintf("%s = %d (%#x)", l.Path, l.Value, l.Value)
	}
	return fmt.Sprintf("%s = %d", l.Path, l.Value)
}

// maxArrayLeaves bounds the elements of a non-byte array that are listed one
// by one; longer arrays are one byte-string leaf.
const maxArrayLeaves = 64

// Leaves reads value as type id and returns its scalars in layout order:
// integers, enums and bools by field path, arrays of bytes and unions that no
// member covers as byte strings. For a union that has a member as big as the
// union, that member is read; the others overlap it. Padding is in no leaf.
func (f *Fields) Leaves(id uint32, value []byte) ([]Leaf, error) {
	t := f.b.Strip(id)
	if t == nil {
		return nil, fmt.Errorf("%w: type %d does not resolve", ErrField, id)
	}
	size, err := f.b.Sizeof(id)
	if err != nil {
		return nil, err
	}
	if uint32(len(value)) < size {
		return nil, fmt.Errorf("%w: %d bytes for a %d byte type", ErrField, len(value), size)
	}
	var out []Leaf
	f.walk(&out, t, "", 0, 0, value[:size])
	return out, nil
}

func (f *Fields) walk(out *[]Leaf, t *btf.Type, path string, bit, bits uint32, buf []byte) {
	join := func(name string) string {
		if path == "" {
			return name
		}
		if name == "" {
			return path
		}
		return path + "." + name
	}
	switch t.Kind {
	case btf.KindInt, btf.KindEnum, btf.KindEnum64:
		width := t.Size * 8
		if bits != 0 {
			width = bits
		} else if t.Kind == btf.KindInt && t.Bits != 0 {
			width = t.Bits
		}
		off := bit
		if t.Kind == btf.KindInt {
			off += t.Offset
		}
		signed := t.Kind == btf.KindInt && t.Encoding&1 != 0
		if t.Kind != btf.KindInt {
			signed = t.KindFlag
		}
		u := getBits(buf, off, width)
		if signed && width < 64 && u>>(width-1)&1 != 0 {
			u |= ^uint64(0) << width
		}
		*out = append(*out, Leaf{Path: path, Bit: off, Bits: width, Value: u, Signed: signed})
	case btf.KindStruct:
		for _, m := range t.Members {
			mt := f.b.Strip(m.Type)
			if mt == nil {
				continue
			}
			f.walk(out, mt, join(m.Name), bit+m.Offset, m.BitfieldSize, buf)
		}
	case btf.KindUnion:
		for _, m := range t.Members {
			mt := f.b.Strip(m.Type)
			if mt == nil {
				continue
			}
			if sz, err := f.b.Sizeof(m.Type); err == nil && sz == t.Size {
				f.walk(out, mt, join(m.Name), bit+m.Offset, m.BitfieldSize, buf)
				return
			}
		}
		*out = append(*out, Leaf{Path: path, Bit: bit, Bits: t.Size * 8, Bytes: append([]byte{}, buf[bit/8:bit/8+t.Size]...)})
	case btf.KindArray:
		elem := f.b.Strip(t.Ref)
		esize, err := f.b.Sizeof(t.Ref)
		if elem == nil || err != nil || esize == 0 {
			return
		}
		if (elem.Kind == btf.KindInt && esize == 1) || t.Nelems > maxArrayLeaves {
			n := esize * t.Nelems
			*out = append(*out, Leaf{Path: path, Bit: bit, Bits: n * 8, Bytes: append([]byte{}, buf[bit/8:bit/8+n]...)})
			return
		}
		for i := range t.Nelems {
			f.walk(out, elem, path+"["+strconv.FormatUint(uint64(i), 10)+"]", bit+i*esize*8, 0, buf)
		}
	}
}
