package loadcheck

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/object"
)

// funcBlob is a BTF blob with an int, a function prototype and the global
// functions called names, each with that prototype.
func funcBlob(names ...string) []byte {
	le := binary.LittleEndian
	strs := "\x00int\x00" + strings.Join(names, "\x00") + "\x00"
	var types []byte
	put := func(v ...uint32) {
		for _, x := range v {
			types = le.AppendUint32(types, x)
		}
	}
	put(1, btfKindInt<<24, 4, 0x20) // [1] int
	put(0, btfKindFuncProt<<24, 1)  // [2] int (void)
	off := 5
	for _, n := range names {
		put(uint32(off), btfKindFunc<<24|btfLinkageGlobal, 2) // [3...] a global function
		off += len(n) + 1
	}
	var b []byte
	b = le.AppendUint16(b, btfHeaderMagic)
	b = append(b, 1, 0)
	b = le.AppendUint32(b, 24)
	b = le.AppendUint32(b, 0)
	b = le.AppendUint32(b, uint32(len(types)))
	b = le.AppendUint32(b, uint32(len(types)))
	b = le.AppendUint32(b, uint32(len(strs)))
	b = append(b, types...)
	return append(b, strs...)
}

func linkages(t *testing.T, blob []byte) map[string]int {
	t.Helper()
	_, index, err := btfTypes(blob)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int{}
	for _, ty := range index {
		if ty.kind == btfKindFunc {
			out[ty.name] = ty.vlen
		}
	}
	return out
}

func TestSanitizeBTF(t *testing.T) {
	for _, tc := range []struct {
		name string
		o    BTFSanitize
		want map[string]int
	}{
		{"nothing", BTFSanitize{}, map[string]int{"a": 1, "cel_expr_1": 1}},
		{"all static", BTFSanitize{AllStatic: true}, map[string]int{"a": 0, "cel_expr_1": 0}},
		{"some static", BTFSanitize{Static: func(n string) bool { return strings.HasPrefix(n, "cel_expr_") }}, map[string]int{"a": 1, "cel_expr_1": 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			blob := funcBlob("a", "cel_expr_1")
			if err := SanitizeBTF(blob, tc.o); err != nil {
				t.Fatal(err)
			}
			got := linkages(t, blob)
			for n, w := range tc.want {
				if got[n] != w {
					t.Errorf("function %s has linkage %d, want %d", n, got[n], w)
				}
			}
		})
	}
	if err := SanitizeBTF([]byte("not btf"), BTFSanitize{AllStatic: true}); err == nil {
		t.Error("a blob that is not BTF was accepted")
	}
}

// TestStaticFuncs sends the functions that ebpf/object made static as static:
// the hidden and internal subprograms of hidden.c, not the default one. A guest
// started without -data ebpf/testdata/object skips it; the host suite runs it.
func TestStaticFuncs(t *testing.T) {
	root := os.Getenv("LOADCHECK_ROOT")
	if root == "" {
		root = filepath.Join("..", "..", "..")
	}
	path := filepath.Join(root, "ebpf", "testdata", "object", "hidden.bpfel.o")
	if _, err := os.Stat(path); err != nil && os.Getenv("LOADCHECK_ROOT") != "" {
		t.Skipf("no fixture in the guest: %v", err)
	}
	c, err := object.LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	blob := slices.Clone(c.BTF.Raw())
	if err := StaticFuncs(blob, c.BTF); err != nil {
		t.Fatal(err)
	}
	sent, err := btf.Parse(blob)
	if err != nil {
		t.Fatal(err)
	}
	for name, linkage := range map[string]uint32{
		"hidden_word": btf.LinkageStatic, "internal_word": btf.LinkageStatic,
		"weak_hidden_word": btf.LinkageStatic, "default_word": btf.LinkageGlobal,
	} {
		if f := sent.Func(name); f == nil || f.Linkage != linkage {
			t.Errorf("%s: %+v, want linkage %d", name, f, linkage)
		}
	}
}
