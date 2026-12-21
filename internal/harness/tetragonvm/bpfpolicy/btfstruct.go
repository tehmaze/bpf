package bpfpolicy

import (
	"fmt"

	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/ctx"
)

// record builds the bytes of a struct that the BPF object defines, from the
// object's own BTF, so that the layout is the one the program was compiled
// for. It is a scratch kernel memory of its own.
type record struct {
	k   *ctx.Kernel
	obj *ctx.Object
}

func newRecord(spec *btf.Spec, name string) (*record, error) {
	k := ctx.NewKernel(spec)
	o, err := k.Alloc(name)
	if err != nil {
		return nil, fmt.Errorf("struct %s: %w", name, err)
	}
	return &record{k: k, obj: o}, nil
}

// set stores a scalar at a dotted member path.
func (r *record) set(path string, v uint64) error {
	return r.obj.Set(path, v)
}

// bytes returns the contents of the struct.
func (r *record) bytes() ([]byte, error) {
	b := make([]byte, r.obj.Size())
	if err := r.k.Memory().Read(b, r.obj.Addr()); err != nil {
		return nil, err
	}
	return b, nil
}
