package btf

import (
	"bytes"
	"compress/gzip"
	"debug/elf"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
)

func writeFile(t testing.TB, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func gzipBytes(t testing.TB, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestLoadFile(t *testing.T) {
	eachFixture(t, func(t *testing.T, name, endian string) {
		obj, err := os.ReadFile(fixture(name, endian) + ".o")
		if err != nil {
			t.Fatal(err)
		}
		raw := elfSection(t, name, endian, ".BTF")
		want, err := Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		files := map[string][]byte{
			"obj.o":      obj,
			"obj.o.gz":   gzipBytes(t, obj),
			"btf.raw":    raw,
			"btf.raw.gz": gzipBytes(t, raw),
		}
		for fname, data := range files {
			got, err := LoadFile(writeFile(t, fname, data))
			if err != nil {
				t.Errorf("%s: %v", fname, err)
				continue
			}
			if len(got.Types) != len(want.Types) || got.Order != want.Order || !bytes.Equal(got.Raw(), raw) {
				t.Errorf("%s: %d types, order %v; want %d types, order %v", fname, len(got.Types), got.Order, len(want.Types), want.Order)
			}
		}
	})
}

func TestLoadFileErrors(t *testing.T) {
	obj, err := os.ReadFile(fixture("basic", "bpfel") + ".o")
	if err != nil {
		t.Fatal(err)
	}
	// An ELF file whose .BTF is gone: the sections are renamed in place.
	noBTF := bytes.ReplaceAll(obj, []byte(".BTF\x00"), []byte(".XXX\x00"))
	if f, err := elf.NewFile(bytes.NewReader(noBTF)); err != nil || f.Section(".BTF") != nil {
		t.Fatalf("test object is not what it should be: %v", err)
	}
	gz := gzipBytes(t, obj)

	cases := []struct {
		name string
		path string
		is   error
	}{
		{"missing", filepath.Join(t.TempDir(), "nope"), os.ErrNotExist},
		{"empty", writeFile(t, "empty", nil), ErrMalformed},
		{"garbage", writeFile(t, "garbage", bytes.Repeat([]byte{7}, 100)), ErrMalformed},
		{"no .BTF", writeFile(t, "nobtf.o", noBTF), ErrNotFound},
		{"truncated elf", writeFile(t, "trunc.o", obj[:100]), nil},
		{"truncated gzip", writeFile(t, "trunc.gz", gz[:len(gz)/2]), nil},
		{"bad gzip", writeFile(t, "bad.gz", []byte{0x1f, 0x8b, 1, 2, 3}), nil},
		{"directory", t.TempDir(), nil},
	}
	for _, c := range cases {
		spec, err := LoadFile(c.path)
		if err == nil || spec != nil {
			t.Errorf("%s: spec %v err %v, want an error", c.name, spec != nil, err)
			continue
		}
		if c.is != nil && !errors.Is(err, c.is) {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.is)
		}
	}
}

func TestFromELFNotFound(t *testing.T) {
	f, err := elf.Open(fixture("basic", "bpfel") + ".o")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if spec, err := FromELF(f); err != nil || len(spec.Types) < 2 {
		t.Fatalf("FromELF: %v", err)
	}
	// An ELF file built in memory with no sections at all.
	empty := &elf.File{FileHeader: f.FileHeader}
	if _, err := FromELF(empty); !errors.Is(err, ErrNotFound) {
		t.Errorf("err = %v, want ErrNotFound", err)
	}
}

func TestTypesByName(t *testing.T) {
	b := newBuilder()
	b.int("int", 4)                        // 1
	s1 := b.compound(KindStruct, "dup", 4) // 2
	b.ref(KindTypedef, "dup", 1)           // 3
	s2 := b.compound(KindStruct, "dup", 8) // 4
	fn := b.ref(KindFunc, "f", b.proto(1)) // 6 (proto is 5)
	b.compound(KindStruct, "", 1)          // 7 anonymous
	spec := b.spec(t)

	ids := func(ts []*Type) []uint32 {
		var out []uint32
		for _, t := range ts {
			out = append(out, t.ID)
		}
		return out
	}
	if got := ids(spec.TypesByName("dup", KindStruct)); len(got) != 2 || got[0] != s1 || got[1] != s2 {
		t.Errorf("structs named dup: %v, want [%d %d]", got, s1, s2)
	}
	if got := ids(spec.TypesByName("dup", KindTypedef)); len(got) != 1 || got[0] != 3 {
		t.Errorf("typedefs named dup: %v", got)
	}
	if got := ids(spec.TypesByName("f", KindFunc)); len(got) != 1 || got[0] != fn {
		t.Errorf("funcs named f: %v", got)
	}
	if spec.Func("f") == nil || spec.Func("dup") != nil {
		t.Error("Func lookup wrong")
	}
	for _, c := range []struct {
		name string
		k    Kind
	}{{"dup", KindUnion}, {"nope", KindStruct}, {"", KindStruct}} {
		if got := spec.TypesByName(c.name, c.k); got != nil {
			t.Errorf("TypesByName(%q, %v) = %v, want nil", c.name, c.k, got)
		}
	}
	if (*Spec)(nil).TypesByName("dup", KindStruct) != nil {
		t.Error("nil Spec finds a type")
	}
	// The pointers are into Types, not copies.
	if ts := spec.TypesByName("dup", KindStruct); ts[0] != &spec.Types[s1] {
		t.Error("TypesByName returns copies")
	}
}

func TestTypesByNameConcurrent(t *testing.T) {
	spec := mustSpec(t, "globals", "bpfel")
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if len(spec.TypesByName("dd", KindStruct)) != 1 || spec.Datasec(".data") == nil {
				t.Error("lookup failed")
			}
		}()
	}
	wg.Wait()
}

func TestTypesByNameFixtures(t *testing.T) {
	eachFixture(t, func(t *testing.T, name, endian string) {
		spec := mustSpec(t, name, endian)
		for i := range spec.Types {
			ty := &spec.Types[i]
			if ty.Name == "" {
				continue
			}
			found := false
			for _, m := range spec.TypesByName(ty.Name, ty.Kind) {
				found = found || m == ty
			}
			if !found {
				t.Fatalf("%v %q not found by name", ty.Kind, ty.Name)
			}
		}
	})
}

func TestLines(t *testing.T) {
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
		checked := 0
		for sec, recs := range ext.Lines {
			// Section offsets are bytes; a linked program counts slots.
			slots := make([]LineInfo, len(recs))
			for i, r := range recs {
				slots[i] = r
				slots[i].InsnOff = r.InsnOff / 8
			}
			lt, err := spec.Lines(slots)
			if err != nil {
				t.Fatalf("%s: %v", sec, err)
			}
			if len(lt) != len(recs) {
				t.Fatalf("%s: %d lines from %d records", sec, len(lt), len(recs))
			}
			for i, l := range lt {
				if l.File == "" || l.Line == 0 {
					t.Errorf("%s[%d]: %+v lacks a file or line", sec, i, l)
				}
				if i > 0 && l.Insn < lt[i-1].Insn {
					t.Errorf("%s: table is not sorted at %d", sec, i)
				}
				// Lookup lands on the last entry at that slot.
				got, ok := lt.Lookup(l.Insn)
				if !ok || got.Insn != l.Insn {
					t.Errorf("%s: Lookup(%d) = %+v, %v", sec, l.Insn, got, ok)
				}
				checked++
			}
			first := lt[0].Insn
			if first > 0 {
				if _, ok := lt.Lookup(first - 1); ok {
					t.Errorf("%s: Lookup before the first entry succeeded", sec)
				}
			}
			last := lt[len(lt)-1]
			if got, ok := lt.Lookup(last.Insn + 1000); !ok || got.Insn != last.Insn {
				t.Errorf("%s: Lookup past the end = %+v, %v", sec, got, ok)
			}
		}
		if checked == 0 {
			t.Skip("no line_info in this fixture")
		}
	})
}

func TestLinesBadString(t *testing.T) {
	spec := mustSpec(t, "basic", "bpfel")
	if _, err := spec.Lines([]LineInfo{{FileNameOff: 1 << 30}}); !errors.Is(err, ErrMalformed) {
		t.Errorf("err = %v, want ErrMalformed", err)
	}
	if _, ok := LineTable(nil).Lookup(0); ok {
		t.Error("empty table found a line")
	}
}

func BenchmarkParse(b *testing.B) {
	data := elfSection(b, "globals", "bpfel", ".BTF")
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Parse(data); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkParseLarge parses a synthetic BTF of the size of a kernel's: 150k
// types, a third of them structs.
func BenchmarkParseLarge(b *testing.B) {
	bl := newBuilder()
	intT := bl.int("int", 4)
	for i := range 150000 {
		name := "t" + string(rune('a'+i%26)) + strconv.Itoa(i)
		switch i % 3 {
		case 0:
			bl.compound(KindStruct, name, 24, [3]any{"a", intT, uint32(0)}, [3]any{"b", intT, uint32(32)}, [3]any{"c", intT, uint32(64)})
		case 1:
			bl.ref(KindTypedef, name, intT)
		default:
			bl.ptr(intT)
		}
	}
	data := bl.bytes()
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		spec, err := Parse(data)
		if err != nil {
			b.Fatal(err)
		}
		_ = spec
	}
}

func BenchmarkTypesByName(b *testing.B) {
	bl := newBuilder()
	intT := bl.int("int", 4)
	for i := range 150000 {
		bl.ref(KindTypedef, "t"+strconv.Itoa(i), intT)
	}
	spec := bl.spec(b)
	spec.TypesByName("t1", KindTypedef)
	b.ReportAllocs()
	for b.Loop() {
		if len(spec.TypesByName("t149999", KindTypedef)) != 1 {
			b.Fatal("not found")
		}
	}
}
