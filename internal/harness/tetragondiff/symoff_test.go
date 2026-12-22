package tetragondiff

import (
	"bytes"
	"debug/elf"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// buildTarget cross-builds a small linux/amd64 program with a symbol table
// (test binaries are stripped) and returns its path. Its function
// main.target is the uprobe target the tests look up.
func buildTarget(t *testing.T, ldflags ...string) string {
	t.Helper()
	if testing.Short() {
		t.Skip("builds a program")
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skipf("builds a program: %v", err)
	}
	dir := t.TempDir()
	src := `package main

//go:noinline
func target(n int) int { return n*2 + 1 }

func main() { println(target(3)) }
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module target\n\ngo 1.21\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "target")
	args := []string{"build", "-o", exe}
	if len(ldflags) > 0 {
		args = append(args, "-ldflags="+strings.Join(ldflags, " "))
	}
	cmd := exec.Command("go", append(args, ".")...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0", "GOWORK=off", "GOFLAGS=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return exe
}

// TestSymbolOffset finds a function of a built program and checks that the
// file has the first bytes of its code at the offset.
func TestSymbolOffset(t *testing.T) {
	exe := buildTarget(t)
	const sym = "main.target"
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
	t.Fatalf("the program has no symbol %s", sym)
}

func TestSymbolOffsetMissing(t *testing.T) {
	exe := buildTarget(t)
	if _, err := SymbolOffset(exe, "no.such.function"); err == nil {
		t.Error("an unknown function has an offset")
	}
}

// TestSymbolOffsetStripped looks the function up in a program without a symbol
// table, as the test binaries of go test are, and finds the offset the symbol
// table gives for the same program with one.
func TestSymbolOffsetStripped(t *testing.T) {
	const sym = "main.target"
	// The two builds have the same code, so the same offset.
	full, err := SymbolOffset(buildTarget(t), sym)
	if err != nil {
		t.Fatal(err)
	}
	stripped := buildTarget(t, "-s", "-w")
	if f, err := elf.Open(stripped); err != nil {
		t.Fatal(err)
	} else {
		_, serr := f.Symbols()
		_ = f.Close()
		if serr == nil {
			t.Fatal("the program still has a symbol table")
		}
	}
	got, err := SymbolOffset(stripped, sym)
	if err != nil {
		t.Fatal(err)
	}
	if got != full {
		t.Errorf("offset %#x in the stripped program, %#x with symbols", got, full)
	}
}
