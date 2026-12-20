package object

import (
	"encoding/binary"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// notRunnable reports why a program cannot run on the VM of this module, or
// "".
func notRunnable(c *Collection, p *Program, endian string) string {
	for _, mi := range p.Maps {
		switch {
		case len(c.Maps[mi].JumpTable) > 0:
			return "the VM has no gotox"
		case c.Maps[mi].Internal && endian == "bpfeb":
			return "the data of a big-endian object is big endian and the VM guest is little endian"
		}
	}
	return ""
}

// TestNewVMRuns runs every loadable program that declares a test_retval, end
// to end through NewVM, and compares the result with the value the C source
// declares. Program arrays are filled from their initializers, so the tail
// call in mapmap.c reaches prog_b.
func TestNewVMRuns(t *testing.T) {
	ran := map[string]int{}
	eachFixture(t, func(t *testing.T, name, endian string) {
		c := mustLoad(t, name, endian)
		for _, p := range c.Programs {
			var want uint64
			found := false
			for _, tag := range declTags(c, p.Name) {
				if v, ok := strings.CutPrefix(tag, "comment:test_retval="); ok {
					n, err := strconv.ParseUint(v, 0, 64)
					if err != nil {
						t.Fatalf("%s: tag %q: %v", p.Name, tag, err)
					}
					want, found = n, true
				}
			}
			if !found {
				continue
			}
			t.Run(p.Name, func(t *testing.T) {
				if p.Err != nil {
					t.Fatalf("does not load: %v", p.Err)
				}
				if why := notRunnable(c, p, endian); why != "" {
					t.Skip(why)
				}
				vm, err := c.NewVM(p.Name)
				if err != nil {
					t.Fatal(err)
				}
				got, err := vm.Run(make([]byte, 64))
				if err != nil {
					t.Fatal(err)
				}
				if got != want {
					t.Errorf("returned %d, want %d", got, want)
				}
				ran[name+"."+endian]++
			})
		}
	})
	want := map[string]int{
		"basic.bpfel": 8, "basic.bpfeb": 8, "errors.bpfel": 2, "errors.bpfeb": 2,
		"globals.bpfel": 5, "mapmap.bpfel": 3, "mapmap.bpfeb": 3,
	}
	for k, n := range want {
		if ran[k] != n {
			t.Errorf("%s: %d programs ran, want %d", k, ran[k], n)
		}
	}
}

func TestNewMaps(t *testing.T) {
	c := mustLoad(t, "globals", "bpfel")
	ms, err := c.NewMaps()
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != len(c.Maps) {
		t.Fatalf("%d maps for %d specs", len(ms), len(c.Maps))
	}
	for i, spec := range c.Maps {
		m := ms[i]
		if m == nil || m.Type() != spec.Type || m.ValueSize() != spec.ValueSize || m.MaxEntries() != spec.MaxEntries {
			t.Errorf("%s: %v does not match %+v", spec.Name, m, spec)
			continue
		}
		if got := m.Lookup(make([]byte, 4)); string(got) != string(spec.Init) {
			t.Errorf("%s: key 0 holds %x, want %x", spec.Name, got, spec.Init)
		}
	}

	// Hash and array maps from the BTF definitions.
	c = mustLoad(t, "basic", "bpfel")
	ms, err = c.NewMaps()
	if err != nil {
		t.Fatal(err)
	}
	for i, spec := range c.Maps {
		if ms[i] == nil || ms[i].Type() != spec.Type || ms[i].KeySize() != spec.KeySize || ms[i].MaxEntries() != spec.MaxEntries {
			t.Errorf("%s: %v does not match %+v", spec.Name, ms[i], spec)
		}
	}
}

// TestNewMapsPartial checks that a map the package cannot create is nil and
// reported, and that the others are made.
func TestNewMapsPartial(t *testing.T) {
	c := mustLoad(t, "mapmap", "bpfel")
	ms, err := c.NewMaps()
	if !errors.Is(err, ErrUnsupportedMap) {
		t.Fatalf("err = %v, want ErrUnsupportedMap", err)
	}
	for i, spec := range c.Maps {
		switch spec.Type {
		case maps.TypeArrayOfMaps, maps.TypeHashOfMaps:
			if ms[i] != nil || !strings.Contains(err.Error(), spec.Name) {
				t.Errorf("%s: %v, err %v; want a nil map named in the error", spec.Name, ms[i], err)
			}
		default:
			if ms[i] == nil {
				t.Errorf("%s: not created", spec.Name)
			}
		}
	}
	// Program arrays hold the VMs of their initializers.
	for i, spec := range c.Maps {
		pa, ok := ms[i].(*maps.ProgArray)
		if !ok {
			continue
		}
		for _, sl := range spec.Slots {
			if _, ok := pa.Get(sl.Index).(*ebpf.VM); !ok {
				t.Errorf("%s slot %d: %T, want the VM of %s", spec.Name, sl.Index, pa.Get(sl.Index), sl.Program)
			}
		}
		if pa.Get(0) != nil {
			t.Errorf("%s slot 0 should be empty", spec.Name)
		}
	}
}

func TestNewVMErrors(t *testing.T) {
	c := mustLoad(t, "errors", "bpfel")
	if _, err := c.NewVM("nonexistent"); err == nil {
		t.Error("missing program: want an error")
	}
	// A strong kfunc that the caller does not supply fails New; the weak
	// ksym of ksym_user reads 0.
	if _, err := c.NewVM("kfunc_user"); !errors.Is(err, ebpf.ErrUnknownKfunc) {
		t.Errorf("kfunc_user: err = %v, want ErrUnknownKfunc", err)
	}
	if _, err := c.NewVM("ksym_user"); err != nil {
		t.Errorf("ksym_user: %v", err)
	}
	for _, name := range []string{"core_user", "kconfig_user", "jt_bad"} {
		_, err := c.NewVM(name)
		if err == nil {
			t.Errorf("%s: want an error", name)
			continue
		}
		if !errors.Is(err, c.Program(name).Err) && !strings.Contains(err.Error(), "cannot run") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if _, err := c.NewVM("ok_const"); err != nil {
		t.Errorf("ok_const: %v", err)
	}

	// A program that uses a map that cannot be created.
	c = mustLoad(t, "basic", "bpfel")
	p := c.Program("sock_map")
	if p == nil || len(p.Maps) == 0 {
		t.Fatal("sock_map uses no map")
	}
	c.Maps[p.Maps[0]].Type = maps.TypeRingBuf
	if _, err := c.NewVM("sock_map"); !errors.Is(err, ErrUnsupportedMap) {
		t.Errorf("err = %v, want ErrUnsupportedMap", err)
	}
	// Options reach the VM.
	c = mustLoad(t, "basic", "bpfel")
	vm, err := c.NewVM("sock_const", ebpf.WithInstructionLimit(1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vm.Run(make([]byte, 8)); err == nil {
		t.Error("instruction limit of 1: want an error")
	}
}

// TestKernelErrors checks that the CO-RE and kconfig fixtures report their
// reasons and that the other programs of the object load.
func TestKernelErrors(t *testing.T) {
	c := mustLoad(t, "errors", "bpfel")
	for name, want := range map[string]error{
		"kconfig_user": ErrKconfig, "core_user": ErrCORE,
	} {
		p := c.Program(name)
		if p == nil || !errors.Is(p.Err, want) || p.Instructions != nil {
			t.Errorf("%s: %+v, want %v", name, p, want)
		}
		if p != nil && errors.Is(p.Err, ErrUnsupportedReloc) {
			t.Errorf("%s: err %v also unsupported", name, p.Err)
		}
	}
	if p := c.Program("ok_const"); p == nil || p.Err != nil {
		t.Errorf("ok_const: %+v", p)
	}
}

// TestXDPObjects loads the hand-built objects of the xdp fixtures. Their
// sections are named "prog", "tcp" and so on, which give no program type.
func TestXDPObjects(t *testing.T) {
	c, err := LoadFile("../testdata/xdp/protocount.o")
	if err != nil {
		t.Fatal(err)
	}
	if c.License != "" || len(c.Maps) != 1 || c.Maps[0].Name != "counts" {
		t.Errorf("license %q, maps %+v", c.License, c.Maps)
	}
	p := c.Program("entry")
	if p == nil || p.Section != "prog" || p.Type != 0 || !errors.Is(p.Err, ErrUnknownSection) || p.Instructions == nil {
		t.Fatalf("entry = %+v", p)
	}
	if _, err := c.NewVM("entry"); err != nil {
		t.Fatal(err)
	}
	// Run it over the maps of NewMaps to see its effect.
	ms, err := c.NewMaps()
	if err != nil {
		t.Fatal(err)
	}
	vm, err := ebpf.New(p.Instructions, ebpf.WithMaps(ms...))
	if err != nil {
		t.Fatal(err)
	}
	// An Ethernet frame with an IPv4 header that carries UDP: class 1.
	pkt := make([]byte, 64)
	binary.BigEndian.PutUint16(pkt[12:], 0x0800)
	pkt[14] = 0x45
	pkt[23] = 17
	for range 3 {
		if _, err := vm.Run(pkt); err != nil {
			t.Fatal(err)
		}
	}
	got := ms[0].Lookup([]byte{1, 0, 0, 0})
	if len(got) != 8 || binary.LittleEndian.Uint64(got) != 3 {
		t.Errorf("counts[1] = %x, want 3", got)
	}
}
