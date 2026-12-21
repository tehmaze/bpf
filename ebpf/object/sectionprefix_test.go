package object

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestSectionPrefixes loads sections.c, whose programs sit in sections
// libbpf does not know ("tc/entry", "tc/tail", "xdp/entry"): without the
// option they are untyped, as libbpf leaves them; with it they take the type
// cilium/ebpf gives them, and the tc entry tail-calls into the tc tail.
func TestSectionPrefixes(t *testing.T) {
	want := map[string]struct {
		typ    progs.Type
		attach progs.AttachType
	}{
		"tc_entry":  {progs.TypeSchedCLS, 0},
		"tc_tail":   {progs.TypeSchedCLS, 0},
		"xdp_entry": {progs.TypeXDP, progs.AttachXDP},
	}
	for _, endian := range endians {
		t.Run(endian, func(t *testing.T) {
			file := objectDir + "/sections." + endian + ".o"
			c, err := LoadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			for name := range want {
				if p := c.Program(name); p == nil || p.Type != progs.TypeUnspec || !errors.Is(p.Err, ErrUnknownSection) {
					t.Errorf("without the option, %s: %+v", name, p)
				}
			}

			c, err = LoadFile(file, WithSectionPrefixes())
			if err != nil {
				t.Fatal(err)
			}
			if len(c.Programs) != len(want) {
				t.Errorf("%d programs, want %d", len(c.Programs), len(want))
			}
			for name, w := range want {
				p := c.Program(name)
				if p == nil || p.Type != w.typ || p.AttachType != w.attach || p.AttachTo != "" || p.Err != nil {
					t.Errorf("%s: %+v, want type %v attach %v", name, p, w.typ, w.attach)
				}
			}
			vm, err := c.NewVM("tc_entry")
			if err != nil {
				t.Fatal(err)
			}
			if got, err := vm.Run(make([]byte, 64)); err != nil || got != 7 {
				t.Errorf("tc_entry = %d, %v; want 7 from the tail call", got, err)
			}
		})
	}
}

// TestSectionPrefixesCilium checks the rule on the objects of the Cilium
// datapath, when they are cached (BPF_CILIUM_OBJECTS names their directory):
// with the option every program has a type, as cilium/ebpf reads them. The
// objects are built from Cilium's sources and are not part of the
// repository.
func TestSectionPrefixesCilium(t *testing.T) {
	dir := os.Getenv("BPF_CILIUM_OBJECTS")
	if dir == "" {
		t.Skip("BPF_CILIUM_OBJECTS is not set")
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.o"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no objects in %s: %v", dir, err)
	}
	untyped := 0
	for _, f := range files {
		before, err := LoadFile(f)
		if err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		c, err := LoadFile(f, WithSectionPrefixes())
		if err != nil {
			t.Fatal(err)
		}
		for i, p := range c.Programs {
			if before.Programs[i].Type == progs.TypeUnspec {
				untyped++
			}
			if p.Type == progs.TypeUnspec || errors.Is(p.Err, ErrUnknownSection) {
				t.Errorf("%s: %s in %q: %v, %v", filepath.Base(f), p.Name, p.Section, p.Type, p.Err)
			}
		}
	}
	t.Logf("%d objects, %d programs typed by the option", len(files), untyped)
}
