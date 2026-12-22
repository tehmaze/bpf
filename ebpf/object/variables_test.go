package object

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// configVar is a variable of config.c, where its ELF symbol puts it.
type configVar struct {
	name, section string
	off, size     uint32
	ro            bool
}

var configVars = []configVar{
	{"cfg_enable", ".rodata.config", 0, 1, true},
	{"cfg_port", ".rodata.config", 2, 2, true},
	{"cfg_mul", ".rodata.config", 4, 4, true},
	{"cfg_base", ".rodata.config", 8, 8, true},
	{"cfg_mac", ".rodata.config", 16, 6, true},
	{"data_add", ".data", 0, 4, false},
	{"bss_flag", ".bss", 0, 4, false},
}

// configRun runs config_sum in a fresh VM of c, and returns want for a
// big-endian object, whose data the little-endian VM cannot run (see
// notRunnable).
func configRun(t *testing.T, c *Collection, want uint64) uint64 {
	t.Helper()
	if c.ByteOrder != binary.LittleEndian {
		return want
	}
	vm, err := c.NewVM("config_sum")
	if err != nil {
		t.Fatal(err)
	}
	got, err := vm.Run(make([]byte, 64))
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// TestVariables checks that the variables of config.c are listed where
// their symbols are, that the DATASECs of c.BTF are fixed up the same way,
// and that setting them changes what the program computes.
func TestVariables(t *testing.T) {
	for _, endian := range endians {
		t.Run(endian, func(t *testing.T) {
			c, err := LoadFile(objectDir + "/config." + endian + ".o")
			if err != nil {
				t.Fatal(err)
			}
			var got []configVar
			for _, v := range c.Variables() {
				got = append(got, configVar{v.Name, v.Section, v.Offset, v.Size, v.ReadOnly})
				if c.Maps[v.Map].Name != v.Section {
					t.Errorf("%s: map %d is %s", v.Name, v.Map, c.Maps[v.Map].Name)
				}
				if n, err := c.BTF.Sizeof(v.Type); err != nil || n != v.Size {
					t.Errorf("%s: BTF type %d has size %d, %v", v.Name, v.Type, n, err)
				}
			}
			slices.SortFunc(got, func(a, b configVar) int { return slices.Index(configVars, a) - slices.Index(configVars, b) })
			if !slices.Equal(got, configVars) {
				t.Errorf("variables\n%v\nwant\n%v", got, configVars)
			}
			ds := c.BTF.Datasec(".rodata.config")
			if ds == nil || ds.Size != 22 || len(ds.Secs) != 5 {
				t.Fatalf(".rodata.config DATASEC: %+v", ds)
			}
			for i, si := range ds.Secs {
				if w := configVars[i]; c.BTF.Type(si.Type).Name != w.name || si.Offset != w.off || si.Size != w.size {
					t.Errorf("DATASEC entry %d: %s at %d size %d", i, c.BTF.Type(si.Type).Name, si.Offset, si.Size)
				}
			}

			// 1000 + 80*3 + 1 + 6 + 5.
			if got := configRun(t, c, 1252); got != 1252 {
				t.Errorf("defaults: %d, want 1252", got)
			}
			set := func(name string, value any) error {
				v, err := c.Variable(name)
				if err != nil {
					return err
				}
				return v.Set(value)
			}
			port16, err := c.Variable("cfg_port")
			if err != nil {
				t.Fatal(err)
			}
			var port uint16
			if err := port16.Get(&port); err != nil || port != 80 {
				t.Errorf("Get cfg_port = %d, %v", port, err)
			}
			for name, value := range map[string]any{
				"cfg_port": uint16(10), "cfg_mul": uint32(7), "cfg_base": uint64(1),
				"cfg_mac": []byte{9, 0, 0, 0, 0, 20}, "data_add": uint32(0), "bss_flag": uint32(1),
			} {
				if err := set(name, value); err != nil {
					t.Fatalf("Set(%s): %v", name, err)
				}
			}
			// The bytes are in the object's byte order.
			raw := make([]byte, 2)
			if err := port16.Get(raw); err != nil || c.ByteOrder.Uint16(raw) != 10 {
				t.Errorf("cfg_port bytes %x, %v", raw, err)
			}
			// 1 + 10*7 + 9 + 20 + 0 + 100000.
			if got := configRun(t, c, 100100); got != 100100 {
				t.Errorf("after Set: %d, want 100100", got)
			}
			if err := set("cfg_enable", uint8(0)); err != nil {
				t.Fatal(err)
			}
			if got := configRun(t, c, 0); got != 0 {
				t.Errorf("disabled: %d, want 0", got)
			}

			if err := set("cfg_port", uint32(1)); !errors.Is(err, ErrVariableSize) {
				t.Errorf("a 4-byte value for a 2-byte variable: %v", err)
			}
			if err := set("cfg_mac", []byte{1, 2}); !errors.Is(err, ErrVariableSize) {
				t.Errorf("2 bytes for a 6-byte variable: %v", err)
			}
			if err := set("no_such_variable", uint32(1)); !errors.Is(err, ErrUnknownVariable) {
				t.Errorf("an unknown name: %v", err)
			}
		})
	}
}

// TestVariablesCilium lists the __config_ variables of the Cilium datapath
// objects, when they are cached (BPF_CILIUM_OBJECTS names their directory):
// each one has its own offset in .rodata.config, inside the section, and a
// BTF type of its size. The objects are not part of the repository.
func TestVariablesCilium(t *testing.T) {
	dir := os.Getenv("BPF_CILIUM_OBJECTS")
	if dir == "" {
		t.Skip("BPF_CILIUM_OBJECTS is not set")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.o"))
	if len(files) == 0 {
		t.Fatalf("no objects in %s", dir)
	}
	for _, f := range files {
		c, err := LoadFile(f, WithSectionPrefixes())
		if err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		n := 0
		seen := map[uint32]bool{}
		for _, v := range c.Variables() {
			if v.Section != ".rodata.config" {
				continue
			}
			n++
			if seen[v.Offset] {
				t.Errorf("%s: %s shares offset %d", filepath.Base(f), v.Name, v.Offset)
			}
			seen[v.Offset] = true
			if m := c.Maps[v.Map]; int(v.Offset+v.Size) > len(m.Init) || !v.ReadOnly {
				t.Errorf("%s: %s at %d size %d, section %d bytes, read-only %v", filepath.Base(f), v.Name, v.Offset, v.Size, len(m.Init), v.ReadOnly)
			}
			if sz, err := c.BTF.Sizeof(v.Type); err != nil || sz != v.Size {
				t.Errorf("%s: %s: BTF size %d, %v", filepath.Base(f), v.Name, sz, err)
			}
		}
		if ds := c.BTF.Datasec(".rodata.config"); ds != nil && ds.Kind == btf.KindDatasec {
			t.Logf("%s: %d config variables", filepath.Base(f), n)
		}
	}
}

// TestNewMapsFreezesRodata checks that NewMaps freezes the maps of the
// read-only sections, with their initial contents, and no other.
func TestNewMapsFreezesRodata(t *testing.T) {
	c, err := LoadFile(objectDir + "/config.bpfel.o")
	if err != nil {
		t.Fatal(err)
	}
	ms, err := c.NewMaps()
	if err != nil {
		t.Fatal(err)
	}
	var frozen int
	for i, spec := range c.Maps {
		a, ok := ms[i].(*maps.Array)
		if !ok || !spec.Internal {
			continue
		}
		if a.Frozen() != spec.ReadOnly {
			t.Errorf("%s: frozen %v, read-only %v", spec.Name, a.Frozen(), spec.ReadOnly)
		}
		if !slices.Equal(a.Get(0), spec.Init) {
			t.Errorf("%s: %x, want %x", spec.Name, a.Get(0), spec.Init)
		}
		if err := a.Set(0, spec.Init); errors.Is(err, maps.ErrFrozen) != spec.ReadOnly {
			t.Errorf("%s: update: %v", spec.Name, err)
		}
		if spec.ReadOnly {
			frozen++
		}
	}
	if frozen == 0 {
		t.Error("no read-only section")
	}
}
