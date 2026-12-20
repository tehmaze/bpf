package btf

import (
	"debug/elf"
	"errors"
)

// ErrNotFound is returned by lookups that find no type, and by [LoadFile]
// for an ELF file without a .BTF section.
var ErrNotFound = errors.New("btf: not found")

// KernelPath is where a running kernel exposes its own BTF.
const KernelPath = "/sys/kernel/btf/vmlinux"

// LoadFile reads BTF from path: a raw BTF blob (such as [KernelPath] or the
// output of "bpftool btf dump file ... format raw" redirected to a file), or
// an ELF file with a .BTF section (a vmlinux or a clang object). A file
// compressed with gzip is decompressed first.
func LoadFile(path string) (*Spec, error) {
	panic("btf: LoadFile not implemented")
}

// LoadKernel reads the BTF of the running kernel from [KernelPath].
func LoadKernel() (*Spec, error) {
	return LoadFile(KernelPath)
}

// FromELF parses the .BTF section of f. It returns an error wrapping
// [ErrNotFound] when f has none.
func FromELF(f *elf.File) (*Spec, error) {
	panic("btf: FromELF not implemented")
}

// TypesByName returns the types named name, of kind k, in ID order. A
// kernel's BTF can hold several types of one name and kind. It returns nil
// when there is none.
func (b *Spec) TypesByName(name string, k Kind) []*Type {
	panic("btf: TypesByName not implemented")
}

// Raw returns the BTF as it was parsed, in its original byte order: what a
// loader passes to the kernel with BPF_BTF_LOAD.
func (b *Spec) Raw() []byte {
	panic("btf: Raw not implemented")
}

// Format renders type id as C, such as "struct task_struct *" or
// "int (*)(void *, long)", for diagnostics and verifier messages.
func (b *Spec) Format(id uint32) string {
	panic("btf: Format not implemented")
}
