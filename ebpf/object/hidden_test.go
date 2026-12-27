package object

import (
	"bytes"
	"debug/elf"
	"os"
	"testing"

	"github.com/tehmaze/bpf/ebpf/btf"
)

// hiddenWords are the subprograms of hidden.c and the linkage they load with.
var hiddenWords = map[string]uint32{
	"hidden_word":      btf.LinkageStatic,
	"internal_word":    btf.LinkageStatic,
	"weak_hidden_word": btf.LinkageStatic,
	"default_word":     btf.LinkageGlobal,
}

func checkLinkage(t *testing.T, c *Collection, want map[string]uint32) {
	t.Helper()
	for name, linkage := range want {
		f := c.BTF.Func(name)
		if f == nil {
			t.Fatalf("no FUNC %s", name)
		}
		if f.Linkage != linkage {
			t.Errorf("%s: linkage %d, want %d", name, f.Linkage, linkage)
		}
	}
}

func TestHiddenSubprogramsAreStatic(t *testing.T) {
	eachObjectEndian(t, func(t *testing.T, endian string) {
		c := loadObject(t, "hidden", endian)
		checkLinkage(t, c, hiddenWords)

		// The bytes of the BTF are those of the object.
		raw, err := btf.Parse(c.BTF.Raw())
		if err != nil {
			t.Fatal(err)
		}
		if f := raw.Func("hidden_word"); f == nil || f.Linkage != btf.LinkageGlobal {
			t.Errorf("Raw: hidden_word is %+v, want global", f)
		}
	})
}

// TestSymbolVisibility gives the symbol of hidden_word the other
// visibilities: only the internal one makes it static as the hidden one does.
func TestSymbolVisibility(t *testing.T) {
	for vis, linkage := range map[elf.SymVis]uint32{
		elf.STV_DEFAULT:   btf.LinkageGlobal,
		elf.STV_PROTECTED: btf.LinkageGlobal,
		elf.STV_INTERNAL:  btf.LinkageStatic,
	} {
		eachObjectEndian(t, func(t *testing.T, endian string) {
			data, err := os.ReadFile(objectDir + "/hidden." + endian + ".o")
			if err != nil {
				t.Fatal(err)
			}
			setVisibility(t, data, "hidden_word", vis)
			c, err := Load(bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			checkLinkage(t, c, map[string]uint32{"hidden_word": linkage})
		})
	}
}

// setVisibility rewrites st_other of the symbol name in the ELF object data.
func setVisibility(t *testing.T, data []byte, name string, vis elf.SymVis) {
	t.Helper()
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	syms, err := f.Symbols()
	if err != nil {
		t.Fatal(err)
	}
	symtab := f.Section(".symtab")
	for i, s := range syms {
		if s.Name == name {
			// Symbols leaves out the null symbol; st_other is byte 5.
			data[symtab.Offset+uint64(i+1)*elf.Sym64Size+5] = byte(vis)

			return
		}
	}
	t.Fatalf("no symbol %s", name)
}
