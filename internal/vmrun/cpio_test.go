package vmrun

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

type cpioEntry struct {
	name       string
	mode       uint64
	data       []byte
	rmaj, rmin uint64
}

// readCPIO is an independent reader of the newc format, as the kernel's
// unpacker sees it.
func readCPIO(t *testing.T, b []byte) []cpioEntry {
	t.Helper()
	var out []cpioEntry
	align := func(n int) int { return (n + 3) &^ 3 }
	off := 0
	for {
		if off+110 > len(b) {
			t.Fatalf("truncated header at %d", off)
		}
		h := b[off : off+110]
		if string(h[:6]) != "070701" {
			t.Fatalf("bad magic %q at %d", h[:6], off)
		}
		field := func(i int) uint64 {
			v, err := strconv.ParseUint(string(h[6+8*i:6+8*i+8]), 16, 32)
			if err != nil {
				t.Fatalf("field %d: %v", i, err)
			}
			return v
		}
		mode, size, rmaj, rmin, nsize := field(1), int(field(6)), field(9), field(10), int(field(11))
		off += 110
		name := string(b[off : off+nsize-1])
		if b[off+nsize-1] != 0 {
			t.Fatalf("name %q not NUL terminated", name)
		}
		off = align(off + nsize)
		data := b[off : off+size]
		off = align(off + size)
		if name == "TRAILER!!!" {
			if off != len(b) {
				t.Fatalf("%d bytes after trailer", len(b)-off)
			}
			return out
		}
		out = append(out, cpioEntry{name, mode, data, rmaj, rmin})
	}
}

func TestCPIORoundTrip(t *testing.T) {
	var buf bytes.Buffer
	w := newCPIOWriter(&buf)
	w.AddDir("dev", 0o755)
	w.AddChar("dev/console", 0o600, 5, 1)
	w.AddFile("a", 0o755, []byte("x"))         // 1 byte: needs padding
	w.AddFile("bb", 0o644, []byte("hello!!!")) // aligned
	w.AddFile("empty", 0o644, nil)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if buf.Len()%4 != 0 {
		t.Errorf("archive length %d is not a multiple of 4", buf.Len())
	}
	got := readCPIO(t, buf.Bytes())
	want := []cpioEntry{
		{"dev", 0o040755, nil, 0, 0},
		{"dev/console", 0o020600, nil, 5, 1},
		{"a", 0o100755, []byte("x"), 0, 0},
		{"bb", 0o100644, []byte("hello!!!"), 0, 0},
		{"empty", 0o100644, nil, 0, 0},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d entries, want %d", len(got), len(want))
	}
	for i := range want {
		g, w := got[i], want[i]
		if g.name != w.name || g.mode != w.mode || !bytes.Equal(g.data, w.data) || g.rmaj != w.rmaj || g.rmin != w.rmin {
			t.Errorf("entry %d = %+v, want %+v", i, g, w)
		}
	}
}

type failWriter struct{ n int }

func (f *failWriter) Write(p []byte) (int, error) {
	if f.n--; f.n < 0 {
		return 0, fmt.Errorf("disk full")
	}
	return len(p), nil
}

func TestCPIOWriteError(t *testing.T) {
	w := newCPIOWriter(&failWriter{n: 2})
	w.AddFile("a", 0o644, []byte("data"))
	if err := w.Close(); err == nil {
		t.Fatal("write error was swallowed")
	}
}

func TestInitramfsContents(t *testing.T) {
	img, err := Initramfs([]byte("INIT"), []byte("TEST"), Spec{Argv: []string{"/test", "-x"}, Files: []string{"/f"}},
		[]DataFile{{"/src/testdata/a/x.txt", []byte("X"), 0o644}, {"/src/testdata/y.txt", []byte("Y"), 0o600}})
	if err != nil {
		t.Fatal(err)
	}
	names := map[string][]byte{}
	var order []string
	for _, e := range readCPIO(t, img) {
		names[e.name] = e.data
		order = append(order, e.name)
	}
	// Parents come before children, and each directory is made once.
	want := "dev dev/console init vmrun.json test src src/testdata src/testdata/a src/testdata/a/x.txt src/testdata/y.txt"
	if strings.Join(order, " ") != want {
		t.Errorf("entries = %v, want %s", order, want)
	}
	if string(names["src/testdata/a/x.txt"]) != "X" {
		t.Errorf("data file lost: %q", names["src/testdata/a/x.txt"])
	}
	if string(names["init"]) != "INIT" || string(names["test"]) != "TEST" {
		t.Errorf("init/test contents wrong: %q %q", names["init"], names["test"])
	}
	if !bytes.Contains(names["vmrun.json"], []byte(`"argv":["/test","-x"]`)) {
		t.Errorf("spec = %s", names["vmrun.json"])
	}
	if _, ok := names["dev/console"]; !ok {
		t.Error("no /dev/console node")
	}
}

func TestCollectData(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"a.txt": "A", "sub/b.txt": "B"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	got, err := CollectData([]Mount{{dir, "/src/data"}})
	if err != nil {
		t.Fatal(err)
	}
	paths := map[string]string{}
	for _, f := range got {
		paths[f.Path] = string(f.Data)
		if f.Mode != 0o640 {
			t.Errorf("%s mode %o", f.Path, f.Mode)
		}
	}
	if len(paths) != 2 || paths["/src/data/a.txt"] != "A" || paths["/src/data/sub/b.txt"] != "B" {
		t.Errorf("paths = %v", paths)
	}

	if err := os.Symlink("a.txt", filepath.Join(dir, "link")); err != nil {
		t.Skip("no symlinks:", err)
	}
	if _, err := CollectData([]Mount{{dir, "/src/data"}}); err == nil {
		t.Error("a symlink in the data tree was accepted")
	}
	for _, g := range []string{"rel", "/", ""} {
		if _, err := CollectData([]Mount{{dir, g}}); err == nil {
			t.Errorf("guest path %q accepted", g)
		}
	}
	if _, err := CollectData([]Mount{{filepath.Join(dir, "missing"), "/x"}}); err == nil {
		t.Error("missing host directory accepted")
	}
}
