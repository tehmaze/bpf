//go:build linux

package tetragondiff

import (
	"bytes"
	"debug/elf"
	"os"
	"testing"
)

// TestSymbolOffset finds a function of the test binary and checks that the
// file has the first bytes of its code at the offset.
func TestSymbolOffset(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const sym = "github.com/tehmaze/bpf/internal/harness/tetragondiff.SymbolOffset"
	off, err := SymbolOffset(exe, sym)
	if err != nil {
		t.Fatal(err)
	}
	f, err := elf.Open(exe)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	syms, err := f.Symbols()
	if err != nil {
		t.Fatal(err)
	}
	text := f.Section(".text")
	for _, s := range syms {
		if s.Name != sym {
			continue
		}
		want, err := text.Data()
		if err != nil {
			t.Fatal(err)
		}
		want = want[s.Value-text.Addr:][:16]
		raw, err := os.ReadFile(exe)
		if err != nil {
			t.Fatal(err)
		}
		if got := raw[off:][:16]; !bytes.Equal(got, want) {
			t.Errorf("the bytes at offset %#x are % x, the function starts with % x", off, got, want)
		}
		return
	}
	t.Fatalf("the test binary has no symbol %s", sym)
}

func TestSymbolOffsetMissing(t *testing.T) {
	exe, _ := os.Executable()
	if _, err := SymbolOffset(exe, "no.such.function"); err == nil {
		t.Error("an unknown function has an offset")
	}
}
