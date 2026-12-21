package object

import (
	"errors"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf/maps"
)

func TestSharedMaps(t *testing.T) {
	for _, endian := range []string{"bpfel", "bpfeb"} {
		t.Run(endian, func(t *testing.T) {
			writer := loadObject(t, "shared_writer", endian)
			wms, err := writer.NewMaps()
			if err != nil {
				t.Fatal(err)
			}
			shared := writer.MapsByName(wms)

			run := func(t *testing.T, opts ...Option) uint64 {
				t.Helper()
				reader, err := LoadFile(objectDir+"/shared_reader."+endian+".o", opts...)
				if err != nil {
					t.Fatal(err)
				}
				vm, err := reader.NewVM("shared_read")
				if err != nil {
					t.Fatal(err)
				}
				got, err := vm.Run(make([]byte, 64))
				if err != nil {
					t.Fatal(err)
				}
				return got
			}

			// The writer runs over the same maps, shared with itself.
			w2, err := LoadFile(objectDir+"/shared_writer."+endian+".o", WithSharedMaps(shared))
			if err != nil {
				t.Fatal(err)
			}
			wvm, err := w2.NewVM("shared_write")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := wvm.Run(make([]byte, 64)); err != nil {
				t.Fatal(err)
			}

			if got := run(t); got != 0 {
				t.Errorf("unshared: shared_read = %d, want 0 from a map of its own", got)
			}
			if got := run(t, WithSharedMaps(shared)); got != 42 {
				t.Errorf("shared: shared_read = %d, want the writer's 42", got)
			}
		})
	}
}

func TestSharedMapsMismatch(t *testing.T) {
	big, err := maps.New(maps.Spec{Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 2})
	if err != nil {
		t.Fatal(err)
	}
	hash, err := maps.New(maps.Spec{Type: maps.TypeHash, KeySize: 4, ValueSize: 4, MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		m    maps.Map
		want []string
	}{
		{"max entries", big, []string{`"shared_value"`, "max entries 2, want 1"}},
		{"type and value size", hash, []string{`"shared_value"`, "type", "value size 4, want 8"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c, err := LoadFile(objectDir+"/shared_reader.bpfel.o", WithSharedMaps(map[string]maps.Map{"shared_value": tt.m}))
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.NewMaps()
			if !errors.Is(err, ErrSharedMap) {
				t.Fatalf("NewMaps: %v, want ErrSharedMap", err)
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q does not mention %q", err, w)
				}
			}
			if _, err := c.NewVM("shared_read"); !errors.Is(err, ErrSharedMap) {
				t.Errorf("NewVM: %v, want ErrSharedMap", err)
			}
		})
	}

	t.Run("unknown name", func(t *testing.T) {
		c, err := LoadFile(objectDir+"/shared_reader.bpfel.o", WithSharedMaps(map[string]maps.Map{"no_such_map": big}))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.NewMaps(); !errors.Is(err, ErrSharedMap) || !strings.Contains(err.Error(), "no_such_map") {
			t.Errorf("NewMaps: %v, want ErrSharedMap naming no_such_map", err)
		}
	})
}
