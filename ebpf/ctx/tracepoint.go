package ctx

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/tehmaze/bpf/ebpf/progs"
)

// Format is a tracepoint's record layout as tracefs describes it in
// events/<category>/<name>/format.
type Format struct {
	// Category and Name identify the tracepoint ("syscalls",
	// "sys_enter_openat"). The file holds the name only; [ParseFormat]
	// leaves Category empty for the caller to fill in.
	Category, Name string

	// ID is the event ID of the format file.
	ID uint32

	// Fields are the fields of the record, common_* fields first.
	Fields []FormatField
}

// FormatField is one "field:" line of a format file.
type FormatField struct {
	// Decl is the C declaration as written ("const char * filename").
	Decl string

	// Name is the field name ("filename").
	Name string

	// Off and Size place the field in the record; Signed is the signed
	// attribute.
	Off, Size uint32
	Signed    bool

	// DataLoc is set for "__data_loc" fields and RelLoc for "__rel_loc"
	// ones: the 32-bit field holds the offset and length of variable-size
	// data (a string) behind the fixed part of the record, in the low and
	// high 16 bits. For __rel_loc the offset counts from the end of the
	// field.
	DataLoc, RelLoc bool
}

// ParseFormat reads a tracefs format file. The "print fmt:" line is
// ignored. Every "field:" line must carry offset, size and signed.
func ParseFormat(b []byte) (*Format, error) {
	f := &Format{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sawFormat := false
	for line := 1; sc.Scan(); line++ {
		text := strings.TrimSpace(sc.Text())
		switch {
		case text == "":
		case strings.HasPrefix(text, "name:"):
			f.Name = strings.TrimSpace(strings.TrimPrefix(text, "name:"))
		case strings.HasPrefix(text, "ID:"):
			id, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(text, "ID:")), 10, 32)
			if err != nil {
				return nil, fmt.Errorf("ctx: format line %d: bad ID: %w", line, err)
			}
			f.ID = uint32(id)
		case strings.HasPrefix(text, "format:"):
			sawFormat = true
		case strings.HasPrefix(text, "print fmt:"):
			// The format string is of no use to a program.
		case strings.HasPrefix(text, "field:"):
			ff, err := parseFormatField(text)
			if err != nil {
				return nil, fmt.Errorf("ctx: format line %d: %w", line, err)
			}
			f.Fields = append(f.Fields, ff)
		}
	}
	if f.Name == "" {
		return nil, errors.New("ctx: format has no name")
	}
	if !sawFormat || len(f.Fields) == 0 {
		return nil, errors.New("ctx: format has no fields")
	}
	return f, nil
}

func parseFormatField(text string) (FormatField, error) {
	var ff FormatField
	var haveOff, haveSize, haveSigned bool
	for _, part := range strings.Split(text, ";") {
		part = strings.TrimSpace(part)
		key, val, ok := strings.Cut(part, ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		switch key {
		case "field":
			ff.Decl = val
		case "offset", "size", "signed":
			n, err := strconv.ParseUint(val, 10, 32)
			if err != nil {
				return ff, fmt.Errorf("bad %s %q", key, val)
			}
			switch key {
			case "offset":
				ff.Off, haveOff = uint32(n), true
			case "size":
				ff.Size, haveSize = uint32(n), true
			default:
				ff.Signed, haveSigned = n != 0, true
			}
		}
	}
	if ff.Decl == "" || !haveOff || !haveSize || !haveSigned {
		return ff, fmt.Errorf("incomplete field line %q", text)
	}
	ff.Name = declName(ff.Decl)
	if ff.Name == "" {
		return ff, fmt.Errorf("no name in declaration %q", ff.Decl)
	}
	ff.DataLoc = strings.HasPrefix(ff.Decl, "__data_loc ")
	ff.RelLoc = strings.HasPrefix(ff.Decl, "__rel_loc ")
	return ff, nil
}

// declName returns the identifier a C declaration declares: the last
// identifier, ignoring a trailing array suffix.
func declName(decl string) string {
	if i := strings.IndexByte(decl, '['); i >= 0 {
		// "char comm[16]" has the name before the bracket, but
		// "char[] name" (a data_loc) has it after the closing one.
		if j := strings.LastIndexByte(decl, ']'); j >= 0 && strings.TrimSpace(decl[j+1:]) != "" {
			decl = decl[j+1:]
		} else {
			decl = decl[:i]
		}
	}
	decl = strings.TrimSpace(decl)
	end := len(decl)
	start := end
	for start > 0 {
		c := decl[start-1]
		if c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			start--
			continue
		}
		break
	}
	return decl[start:end]
}

// Layout returns the layout of the record. It has the access rules of the
// generic tracepoint context that [Lookup] returns for a program type without
// a format (any aligned load of 1, 2, 4 or 8 bytes from offset 8, past the
// common header, up to 8192 (PERF_MAX_TRACE_SIZE), no stores) and adds the
// names of the fields. The kernel does not check an access against the
// record's size: a load past the fixed part reads the dynamic data of
// data_loc fields, or whatever lies behind the record.
func (f *Format) Layout() *Layout {
	l := &Layout{Type: progs.TypeTracepoint, Struct: f.Name, Size: traceMaxSize, Direct: true, Floor: traceCommonSize}
	for _, ff := range f.Fields {
		l.Fields = append(l.Fields, Field{Name: ff.Name, Off: ff.Off, Size: ff.Size, Kind: KindScalar, Read: true})
	}
	slices.SortStableFunc(l.Fields, func(a, b Field) int { return int(a.Off) - int(b.Off) })
	return l
}

// fixedSize returns the size of the fixed part of the record, the end of the
// last field.
func (f *Format) fixedSize() uint32 {
	var n uint32
	for _, ff := range f.Fields {
		n = max(n, ff.Off+ff.Size)
	}
	return n
}

func (f *Format) field(name string) (FormatField, bool) {
	for _, ff := range f.Fields {
		if ff.Name == name {
			return ff, true
		}
	}
	return FormatField{}, false
}

// Tracepoint is the context of a tracepoint program: one record laid out by
// a [Format], plain memory that the program reads directly.
type Tracepoint struct {
	format *Format
	layout *Layout
	b      []byte
}

var _ Context = (*Tracepoint)(nil)

// NewTracepoint returns a zeroed record of the format.
func NewTracepoint(f *Format) *Tracepoint {
	return &Tracepoint{format: f, layout: f.Layout(), b: make([]byte, f.fixedSize())}
}

// Format returns the format of the record.
func (t *Tracepoint) Format() *Format { return t.format }

// Bytes returns the record, the fixed part followed by the data that
// [Tracepoint.SetString] appended, aliasing t.
func (t *Tracepoint) Bytes() []byte { return t.b }

// Set stores v in the named field, truncated to its size (1, 2, 4 or 8
// bytes). It fails for an unknown field or an array; see
// [Tracepoint.SetBytes].
func (t *Tracepoint) Set(name string, v uint64) error {
	ff, ok := t.format.field(name)
	if !ok {
		return fmt.Errorf("ctx: tracepoint %s has no field %q", t.format.Name, name)
	}
	return storeLE(t.b, ff.Off, ff.Size, v)
}

// SetBytes copies b into the named field, which may be an array such as
// "char comm[16]", and zero-fills the rest of the field. It fails for an
// unknown field or when b is longer than the field.
func (t *Tracepoint) SetBytes(name string, b []byte) error {
	ff, ok := t.format.field(name)
	if !ok {
		return fmt.Errorf("ctx: tracepoint %s has no field %q", t.format.Name, name)
	}
	if uint64(len(b)) > uint64(ff.Size) {
		return fmt.Errorf("ctx: %d bytes do not fit field %q of %d bytes", len(b), name, ff.Size)
	}
	dst := t.b[ff.Off : ff.Off+ff.Size]
	clear(dst)
	copy(dst, b)
	return nil
}

// SetString appends s and a NUL to the dynamic area behind the fixed part of
// the record and points the named "__data_loc" field at it: the 32-bit word
// becomes offset | length<<16, the offset from the start of the record and
// the length including the NUL. For a "__rel_loc" field the offset is
// relative to the end of the field. It fails for an unknown field, a field
// that is not data_loc or rel_loc, or a string that does not fit 16 bits.
func (t *Tracepoint) SetString(name, s string) error {
	ff, ok := t.format.field(name)
	if !ok {
		return fmt.Errorf("ctx: tracepoint %s has no field %q", t.format.Name, name)
	}
	if (!ff.DataLoc && !ff.RelLoc) || ff.Size != 4 {
		return fmt.Errorf("ctx: field %q is not a data_loc field", name)
	}
	off := len(t.b)
	n := len(s) + 1
	if off > 0xffff || n > 0xffff {
		return fmt.Errorf("ctx: string of %d bytes at offset %d does not fit a data_loc word", n, off)
	}
	t.b = append(t.b, s...)
	t.b = append(t.b, 0)
	if ff.RelLoc {
		off -= int(ff.Off + ff.Size)
	}
	binary.LittleEndian.PutUint32(t.b[ff.Off:], uint32(off)|uint32(n)<<16)
	return nil
}

// Layout returns the layout of the format.
func (t *Tracepoint) Layout() *Layout { return t.layout }

// Load returns the little-endian value of size bytes at off in the record:
// the fixed part and the data that [Tracepoint.SetString] appended. Bytes
// behind the record read as zero, as the access checks of the layout let a
// program go that far.
func (t *Tracepoint) Load(off, size uint32) (Value, error) {
	if uint64(off)+uint64(size) <= uint64(len(t.b)) {
		v, err := loadLE(t.b, off, size)
		return Value{Kind: KindScalar, V: v}, err
	}
	var buf [8]byte
	if int(off) < len(t.b) {
		copy(buf[:size], t.b[off:])
	}
	v, err := loadLE(buf[:], 0, size)
	return Value{Kind: KindScalar, V: v}, err
}

// Store refuses every write: tracepoint programs cannot store to their
// context. The error wraps [ErrAccess].
func (t *Tracepoint) Store(off, size uint32, v uint64) error {
	return fmt.Errorf("%w: tracepoint context is read-only (%d bytes at %d)", ErrAccess, size, off)
}

// Packet returns nil, false: a tracepoint has no packet.
func (t *Tracepoint) Packet() ([]byte, bool) { return nil, false }
