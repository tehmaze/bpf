package object

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/tehmaze/bpf/ebpf/ctx"
)

func TestKernelKsyms(t *testing.T) {
	spec := kernelBTF(t, "6.12")
	c, err := LoadFile(filepath.Join(objectDir, "externs_typed.bpfel.o"), WithTargetBTF(spec))
	if err != nil {
		t.Fatal(err)
	}

	// runqueues is a per-CPU variable: without per-CPU areas it has no place.
	if _, err := c.KernelKsyms(ctx.NewKernel(spec)); !errors.Is(err, ctx.ErrNoPerCPU) {
		t.Fatalf("without per-CPU areas: err = %v, want ctx.ErrNoPerCPU", err)
	}

	k := ctx.NewKernel(spec)
	k.PerCPU(2)
	if _, err := c.KernelKsyms(k); err != nil {
		t.Fatal(err)
	}
	table := k.Ksyms()
	if _, ok := table["runqueues"]; !ok {
		t.Errorf("runqueues not placed: %v", table)
	}
	if _, ok := table["weak_runqueues"]; ok {
		t.Errorf("weak_runqueues placed, but the kernel has no such variable")
	}
}
