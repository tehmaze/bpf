//go:build linux

package loadcheck_test

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/object"
	"github.com/tehmaze/bpf/internal/harness/loadcheck"
)

// configObject reads config.bpfel.o of ebpf/testdata/object, under
// LOADCHECK_ROOT in a guest (pass -data ebpf/testdata/object) or the
// repository otherwise.
func configObject(t *testing.T) *object.Collection {
	t.Helper()
	root := os.Getenv("LOADCHECK_ROOT")
	if root == "" {
		root = filepath.Join("..", "..", "..")
	}
	path := filepath.Join(root, "ebpf", "testdata", "object", "config.bpfel.o")
	if _, err := os.Stat(path); err != nil {
		t.Skipf("no fixture: %v", err)
	}
	c, err := object.LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestOracleCollectionVariables sets the variables of config.c, loads
// config_sum in the kernel with LoadCollection and runs it, and compares the
// result with the interpreter's on the same collection: both see the bytes
// that were set. The read-only section's map is frozen, and the perf event
// array without a size is created.
func TestOracleCollectionVariables(t *testing.T) {
	if os.Getenv("LOADCHECK_DISPOSABLE_KERNEL") != "1" {
		t.Skip("kernel loads run only in a disposable kernel: set LOADCHECK_DISPOSABLE_KERNEL=1 (bpf-loadcheck run does)")
	}
	if err := loadcheck.AvailableEBPF(); err != nil {
		t.Skipf("eBPF is not available here: %v", err)
	}
	if k, _ := loadcheck.RunningKernel(); !k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 2}) {
		t.Skipf("Linux %d.%d has no global data: neither BPF_F_RDONLY_PROG nor direct loads of a map value", k.Major, k.Minor)
	}
	if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
		t.Skip("the fixture is little endian")
	}
	for _, tt := range []struct {
		name string
		set  map[string]any
		want uint64
	}{
		{"defaults", nil, 1252},
		{"set", map[string]any{
			"cfg_port": uint16(10), "cfg_mul": uint32(7), "cfg_base": uint64(1),
			"cfg_mac": []byte{9, 0, 0, 0, 0, 20}, "data_add": uint32(0), "bss_flag": uint32(1),
		}, 100100},
		{"disabled", map[string]any{"cfg_enable": uint8(0)}, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			coll := configObject(t)
			for name, v := range tt.set {
				vs, err := coll.Variable(name)
				if err != nil {
					t.Fatal(err)
				}
				if err := vs.Set(v); err != nil {
					t.Fatal(err)
				}
			}
			vm, err := coll.NewVM("config_sum")
			if err != nil {
				t.Fatal(err)
			}
			ours, err := vm.Run(make([]byte, 64))
			if err != nil {
				t.Fatal(err)
			}

			kc, err := loadcheck.LoadCollection(coll, []string{"config_sum"})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = kc.Close() })
			res := kc.Results["config_sum"]
			p := kc.Programs["config_sum"]
			if p == nil {
				t.Fatalf("the kernel rejected config_sum (BTF %s %v): %v\n%s", res.BTF, res.BTFLog, res.Errno, res.Log)
			}
			if res.BTF != loadcheck.BTFUsed || len(res.MapBTFDropped) > 0 {
				t.Errorf("BTF %s (%v: %s), maps created without BTF %v", res.BTF, res.BTFErrno, res.BTFLog, res.MapBTFDropped)
			}
			kernel, err := p.TestRunWith(loadcheck.TestRunOptions{Data: make([]byte, 64)})
			if err != nil {
				t.Fatal(err)
			}
			if uint64(kernel) != tt.want || ours != tt.want {
				t.Errorf("config_sum: kernel %d, interpreter %d, want %d", kernel, ours, tt.want)
			}
			// cfg_events has no max_entries: it was sized to the CPUs.
			if _, ok := kc.Maps["cfg_events"]; !ok {
				t.Error("the zero-entry perf event array was not created")
			}
			// .rodata.config is frozen: user space cannot write it.
			if err := kc.UpdateMap(".rodata.config", make([]byte, 4), make([]byte, 22)); err == nil {
				t.Error("the read-only section's map was not frozen")
			}
		})
	}
}
