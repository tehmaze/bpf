package btf

import (
	"encoding/binary"
	"errors"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"testing"
)

var (
	btfHeader = regexp.MustCompile(`^\[(\d+)\] (\S+) '(.*)'(.*)$`)
	btfAttr   = regexp.MustCompile(`(\w+)=([^\s,]+)`)
	btfMember = regexp.MustCompile(`^\t'(.*)' type_id=(\d+)(?: bits_offset=(\d+))?$`)
	btfSec    = regexp.MustCompile(`^\ttype_id=(\d+) offset=(\d+) size=(\d+)`)
)

// TestParseMatchesBpftool compares every parsed type with the line bpftool
// prints for it, in both byte orders.
func TestParseMatchesBpftool(t *testing.T) {
	eachFixture(t, func(t *testing.T, name, endian string) {
		spec := mustSpec(t, name, endian)
		lines := readGolden(t, name, endian, "btf")

		wantOrder := binary.ByteOrder(binary.LittleEndian)
		if endian == "bpfeb" {
			wantOrder = binary.BigEndian
		}
		if spec.Order != wantOrder {
			t.Errorf("byte order %v, want %v", spec.Order, wantOrder)
		}

		var cur *Type
		member, sec, count := 0, 0, 0
		for _, line := range lines {
			if m := btfHeader.FindStringSubmatch(line); m != nil {
				count++
				id, _ := strconv.Atoi(m[1])
				cur = spec.Type(uint32(id))
				member, sec = 0, 0
				if cur == nil {
					t.Fatalf("type %d missing", id)
				}
				if cur.Kind.String() != m[2] {
					t.Errorf("[%d] kind %v, want %s", id, cur.Kind, m[2])
				}
				want := m[3]
				if want == "(anon)" {
					want = ""
				}
				if cur.Name != want {
					t.Errorf("[%d] name %q, want %q", id, cur.Name, want)
				}
				checkAttrs(t, cur, m[4])
				continue
			}
			if cur == nil {
				t.Fatalf("unexpected line %q", line)
			}
			switch cur.Kind {
			case KindStruct, KindUnion:
				m := btfMember.FindStringSubmatch(line)
				if m == nil || member >= len(cur.Members) {
					t.Fatalf("[%d] member line %q", cur.ID, line)
				}
				got := cur.Members[member]
				member++
				ty, _ := strconv.Atoi(m[2])
				off, _ := strconv.Atoi(m[3])
				if got.Name != m[1] || got.Type != uint32(ty) || got.Offset != uint32(off) {
					t.Errorf("[%d] member %+v, want %q type %d offset %d", cur.ID, got, m[1], ty, off)
				}
			case KindFuncProto:
				m := btfMember.FindStringSubmatch(line)
				if m == nil || member >= len(cur.Params) {
					t.Fatalf("[%d] param line %q", cur.ID, line)
				}
				got := cur.Params[member]
				member++
				ty, _ := strconv.Atoi(m[2])
				if m[1] == "(anon)" {
					m[1] = ""
				}
				if got.Name != m[1] || got.Type != uint32(ty) {
					t.Errorf("[%d] param %+v, want %q type %d", cur.ID, got, m[1], ty)
				}
			case KindDatasec:
				m := btfSec.FindStringSubmatch(line)
				if m == nil || sec >= len(cur.Secs) {
					t.Fatalf("[%d] datasec line %q", cur.ID, line)
				}
				got := cur.Secs[sec]
				sec++
				var w [3]uint32
				for i := range w {
					v, _ := strconv.Atoi(m[i+1])
					w[i] = uint32(v)
				}
				if got != (SecInfo{Type: w[0], Offset: w[1], Size: w[2]}) {
					t.Errorf("[%d] datasec entry %+v, want %v", cur.ID, got, w)
				}
			default:
				t.Fatalf("[%d] unexpected line %q", cur.ID, line)
			}
		}
		if count != len(spec.Types)-1 {
			t.Errorf("bpftool lists %d types, parsed %d", count, len(spec.Types)-1)
		}
	})
}

// checkAttrs compares the key=value pairs of a bpftool header line.
func checkAttrs(t *testing.T, ty *Type, rest string) {
	t.Helper()
	linkage := map[string]uint32{"static": LinkageStatic, "global": LinkageGlobal, "extern": LinkageExtern}
	for _, m := range btfAttr.FindAllStringSubmatch(rest, -1) {
		k, v := m[1], m[2]
		n, numErr := strconv.ParseInt(v, 10, 64)
		var got any
		var want any = n
		switch k {
		case "type_id", "ret_type_id":
			got = int64(ty.Ref)
		case "index_type_id":
			got = int64(ty.IndexType)
		case "nr_elems":
			got = int64(ty.Nelems)
		case "size":
			got = int64(ty.Size)
		case "vlen":
			got = int64(ty.Vlen)
		case "component_idx":
			got = int64(ty.CompIdx)
		case "bits_offset":
			got = int64(ty.Offset)
		case "nr_bits":
			got = int64(ty.Bits)
		case "linkage":
			got, want = ty.Linkage, linkage[v]
		case "encoding":
			enc := map[string]uint32{"(none)": 0, "SIGNED": 1, "CHAR": 2, "BOOL": 4}
			got, want = ty.Encoding, enc[v]
		default:
			t.Errorf("[%d] bpftool attribute %s=%s is not covered", ty.ID, k, v)
			continue
		}
		if k != "linkage" && k != "encoding" && numErr != nil {
			t.Errorf("[%d] attribute %s=%s is not a number", ty.ID, k, v)
			continue
		}
		if got != want {
			t.Errorf("[%d] %v %q: %s = %v, want %v", ty.ID, ty.Kind, ty.Name, k, got, want)
		}
	}
}

// TestParseLocations parses the three kinds of Linux 7.4 that describe the
// call sites of inlined functions. Their parts are skipped, so the types after
// each of them must still be found.
func TestParseLocations(t *testing.T) {
	b := newBuilder()
	intT := b.int("int", 4)
	proto := b.proto(0, [2]any{"x", intT})
	fn := b.ref(KindFunc, "f", proto)
	param := b.add(KindLocParam, "", false, 2, 8, 0x28, 6, 16) // register 6 plus 16
	locProto := b.add(KindLocProto, "", false, 1, 0, param)
	b.add(KindLocSec, "inline.text", false, 1, 0, fn, locProto, 0x40)
	last := b.ptr(intT)

	spec, err := Parse(b.bytes())
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []Type{
		{ID: param, Kind: KindLocParam, Size: 8, Vlen: 2},
		{ID: locProto, Kind: KindLocProto, Vlen: 1},
		{ID: locProto + 1, Kind: KindLocSec, Name: "inline.text", Vlen: 1},
		{ID: last, Kind: KindPtr, Ref: intT},
	} {
		if got := spec.Type(want.ID); got == nil || !reflect.DeepEqual(*got, want) {
			t.Errorf("type %d: got %+v, want %+v", want.ID, got, want)
		}
	}
}

func TestMalformed(t *testing.T) {
	good := elfSection(t, "basic", "bpfel", ".BTF")
	u32 := func(off int, v uint32) []byte {
		c := slices.Clone(good)
		binary.LittleEndian.PutUint32(c[off:], v)
		return c
	}
	cases := map[string][]byte{
		"empty":         nil,
		"short":         good[:10],
		"bad magic":     append([]byte{0, 0}, good[2:]...),
		"truncated":     good[:len(good)/2],
		"huge hdr_len":  u32(4, 1<<31),
		"type off":      u32(8, 1<<30),
		"type len":      u32(12, 1<<31),
		"str off":       u32(16, 1<<31),
		"str len":       u32(20, 1<<31),
		"odd type len":  u32(12, binary.LittleEndian.Uint32(good[12:])-1),
		"first name":    withTypeWord(good, 0, 1<<30),
		"unknown kind":  withTypeWord(good, 4, 31<<24),
		"vlen too big":  withTypeWord(good, 4, uint32(KindStruct)<<24|0xffff),
		"short strings": u32(20, 1),
	}
	for name, data := range cases {
		if _, err := Parse(data); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: err = %v, want ErrMalformed", name, err)
		}
	}
}

// withTypeWord overwrites a little-endian word of the first type record.
func withTypeWord(b []byte, off int, v uint32) []byte {
	c := slices.Clone(b)
	hdr := binary.LittleEndian.Uint32(c[4:])
	typeOff := binary.LittleEndian.Uint32(c[8:])
	binary.LittleEndian.PutUint32(c[hdr+typeOff+uint32(off):], v)
	return c
}

func TestRaw(t *testing.T) {
	eachFixture(t, func(t *testing.T, name, endian string) {
		data := elfSection(t, name, endian, ".BTF")
		spec, err := Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		if string(spec.Raw()) != string(data) {
			t.Error("Raw differs from the parsed bytes")
		}
	})
}

func TestParseExtNilSpec(t *testing.T) {
	ext := elfSection(t, "basic", "bpfel", ".BTF.ext")
	if _, err := ParseExt(ext, nil); !errors.Is(err, ErrMalformed) {
		t.Errorf("err = %v, want ErrMalformed", err)
	}
}

func TestParseExt(t *testing.T) {
	eachFixture(t, func(t *testing.T, name, endian string) {
		spec := mustSpec(t, name, endian)
		raw := elfSection(t, name, endian, ".BTF.ext")
		if raw == nil {
			t.Skip("no .BTF.ext")
		}
		ext, err := ParseExt(raw, spec)
		if err != nil {
			t.Fatal(err)
		}
		if len(ext.Funcs) == 0 {
			t.Fatal("no func_info")
		}
		for sec, fis := range ext.Funcs {
			for _, fi := range fis {
				f := spec.Type(fi.TypeID)
				if f == nil || f.Kind != KindFunc {
					t.Errorf("%s: func_info type %d is %v, want FUNC", sec, fi.TypeID, f)
				}
				if fi.InsnOff%8 != 0 {
					t.Errorf("%s: func_info offset %d is not a byte offset of whole instructions", sec, fi.InsnOff)
				}
			}
		}
		// Byte offsets are kept: line_info of a section starts at its first
		// instruction and increases with the instruction offset.
		for sec, lis := range ext.Lines {
			if len(lis) == 0 {
				continue
			}
			for i, li := range lis {
				if li.InsnOff%8 != 0 || (i > 0 && li.InsnOff < lis[i-1].InsnOff) {
					t.Errorf("%s: line_info %d offset %d", sec, i, li.InsnOff)
				}
			}
		}
		if name == "errors" && len(ext.Core) != 1 {
			t.Errorf("%d CO-RE records, want 1", len(ext.Core))
		}
	})
}

func TestParseExtMalformed(t *testing.T) {
	spec := mustSpec(t, "basic", "bpfel")
	good := elfSection(t, "basic", "bpfel", ".BTF.ext")
	cases := map[string][]byte{
		"empty":     nil,
		"short":     good[:12],
		"bad magic": append([]byte{1, 2}, good[2:]...),
		"truncated": good[:len(good)-7],
		"hdr len":   append(slices.Clone(good[:4]), append([]byte{0xff, 0xff, 0xff, 0x7f}, good[8:]...)...),
	}
	for name, data := range cases {
		if _, err := ParseExt(data, spec); err == nil {
			// A truncation that happens to land on a record boundary of the
			// last section is still a valid, shorter file.
			if name != "truncated" {
				t.Errorf("%s: no error", name)
			}
		} else if !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: err = %v, want ErrMalformed", name, err)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, name := range fixtures {
		for _, endian := range endians {
			f.Add(elfSection(f, name, endian, ".BTF"))
			if b := elfSection(f, name, endian, ".BTF.ext"); b != nil {
				f.Add(b)
			}
		}
	}
	f.Add([]byte{0x9f, 0xeb, 1, 0, 24, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		b, err := Parse(data)
		if err != nil {
			// The same bytes as .BTF.ext must not panic either.
			_, _ = ParseExt(data, &Spec{Order: binary.LittleEndian})
			return
		}
		for id := range b.Types {
			ty := b.Type(uint32(id))
			_ = ty.String()
			_, _ = b.Sizeof(uint32(id))
			_ = b.Strip(uint32(id))
			_ = b.DeclTags(uint32(id))
			_ = b.Format(uint32(id))
			_ = b.TypesByName(ty.Name, ty.Kind)
		}
		_ = b.Func("x")
		_ = b.Datasec(".maps")
		_, _ = ParseCORERelos(data, b)
		_, _ = ParseExt(data, b)
		if len(b.Types) > len(data)/4+1 {
			t.Errorf("%d types from %d bytes", len(b.Types), len(data))
		}
	})
}
