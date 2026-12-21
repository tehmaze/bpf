package btf

import (
	"debug/elf"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const btfDir = "../../internal/testelf/testdata/btf"

var (
	endians  = []string{"bpfel", "bpfeb"}
	fixtures = []string{"basic", "errors", "globals", "mapmap", "jumptab"}
)

func fixture(name, endian string) string { return filepath.Join(btfDir, name+"."+endian) }

// eachFixture runs fn for every committed object, little and big endian.
func eachFixture(t *testing.T, fn func(t *testing.T, name, endian string)) {
	t.Helper()
	for _, name := range fixtures {
		for _, endian := range endians {
			t.Run(name+"."+endian, func(t *testing.T) { fn(t, name, endian) })
		}
	}
}

func readGolden(t testing.TB, name, endian, kind string) []string {
	t.Helper()
	b, err := os.ReadFile(fixture(name, endian) + "." + kind + ".txt")
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(string(b), "\n"), "\n")
}

// elfSection returns a section of a fixture object, or nil.
func elfSection(t testing.TB, name, endian, section string) []byte {
	t.Helper()
	f, err := elf.Open(fixture(name, endian) + ".o")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	s := f.Section(section)
	if s == nil {
		return nil
	}
	b, err := s.Data()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustSpec(t testing.TB, name, endian string) *Spec {
	t.Helper()
	b := elfSection(t, name, endian, ".BTF")
	if b == nil {
		t.Fatal("no .BTF")
	}
	spec, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return spec
}
