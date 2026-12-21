package object

import (
	"path/filepath"
	"runtime"
	"testing"

	"github.com/tehmaze/bpf/ebpf/maps"
)

func TestWithCPUs(t *testing.T) {
	path := filepath.Join(objectDir, "maps.bpfel.o")
	for _, tc := range []struct {
		name string
		opts []Option
		want int
	}{
		{"default", nil, runtime.NumCPU()},
		{"three", []Option{WithCPUs(3)}, 3},
		{"negative", []Option{WithCPUs(-1)}, runtime.NumCPU()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := LoadFile(path, tc.opts...)
			if err != nil {
				t.Fatal(err)
			}
			ms, _ := c.NewMaps()
			i := mapIndexOf(t, c, "percpu_counts")
			pc, ok := ms[i].(maps.PerCPU)
			if !ok {
				t.Fatalf("percpu_counts is %T, not a per-CPU map", ms[i])
			}
			if got := pc.CPUs(); got != tc.want {
				t.Errorf("CPUs() = %d, want %d", got, tc.want)
			}
		})
	}
}

func mapIndexOf(t *testing.T, c *Collection, name string) int {
	t.Helper()
	for i, m := range c.Maps {
		if m.Name == name {
			return i
		}
	}
	t.Fatalf("no map %q", name)
	return -1
}
