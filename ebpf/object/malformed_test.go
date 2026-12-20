package object

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"os"
	"testing"
)

func readFixture(t testing.TB, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// sectionRange returns the file offset and size of a section.
func sectionRange(t testing.TB, obj []byte, name string) (off, size int) {
	t.Helper()
	f, err := elf.NewFile(bytes.NewReader(obj))
	if err != nil {
		t.Fatal(err)
	}
	s := f.Section(name)
	if s == nil {
		t.Fatalf("no section %s", name)
	}
	return int(s.Offset), int(s.Size)
}

func TestMalformed(t *testing.T) {
	good := readFixture(t, fixture("basic", "bpfel")+".o")
	btfOff, _ := sectionRange(t, good, ".BTF")
	extOff, _ := sectionRange(t, good, ".BTF.ext")
	patch := func(off int, b ...byte) []byte {
		c := bytes.Clone(good)
		copy(c[off:], b)
		return c
	}
	relOff, _ := sectionRange(t, good, ".relsocket")
	cases := map[string][]byte{
		"empty":           nil,
		"not ELF":         []byte("this is not an ELF file at all, but long enough"),
		"truncated":       good[:len(good)/2],
		"header only":     good[:64],
		"wrong machine":   patch(18, 62, 0),
		"bad BTF magic":   patch(btfOff, 0, 0),
		"bad BTF hdr len": patch(btfOff+4, 0xff, 0xff, 0xff, 0x7f),
		"bad ext magic":   patch(extOff, 0, 0),
		"bad reloc sym":   patch(relOff+8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff),
		"bad reloc off":   patch(relOff, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7f),
	}
	for name, data := range cases {
		if _, err := Load(bytes.NewReader(data)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	if _, err := LoadFile("does-not-exist.o"); err == nil {
		t.Error("missing file: want an error")
	}
	if _, err := Load(bytes.NewReader(buildELF(binary.LittleEndian, 62, nil))); err == nil {
		t.Error("x86-64 object: want an error")
	}
	// Every prefix of a valid object fails or loads, never panics.
	for n := 0; n < len(good); n += 37 {
		_, _ = Load(bytes.NewReader(good[:n]))
	}
}

// FuzzLoad checks that a damaged object never panics the loader: the
// fixtures are the seeds, and anything that loads must hold together.
func FuzzLoad(f *testing.F) {
	for _, name := range names {
		for _, endian := range endians {
			f.Add(readFixture(f, fixture(name, endian)+".o"))
		}
	}
	f.Add(readFixture(f, "../testdata/xdp/dispatch.o"))
	f.Add(buildELF(binary.LittleEndian, machineBPF, []testSection{{name: "xdp", flags: shfAlloc | shfExecInstr, data: returnZero}}))
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := Load(bytes.NewReader(data))
		if err != nil {
			return
		}
		var total uint64
		for _, m := range c.Maps {
			total += uint64(m.ValueSize) * uint64(m.MaxEntries)
		}
		for _, p := range c.Programs {
			if p.Instructions != nil && len(p.Instructions) < len(p.Raw) {
				t.Fatalf("%s: %d instructions linked from %d", p.Name, len(p.Instructions), len(p.Raw))
			}
			for _, mi := range p.Maps {
				if mi < 0 || mi >= len(c.Maps) {
					t.Fatalf("%s: map index %d of %d", p.Name, mi, len(c.Maps))
				}
			}
		}
		if total > 1<<20 {
			return
		}
		_, _ = c.NewMaps()
		for _, p := range c.Programs {
			if p.Instructions != nil {
				_, _ = c.NewVM(p.Name)
			}
		}
	})
}
