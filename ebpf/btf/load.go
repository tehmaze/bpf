package btf

import (
	"bytes"
	"compress/gzip"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"os"
)

// ErrNotFound is returned by lookups that find no type, and by [LoadFile]
// for an ELF file without a .BTF section.
var ErrNotFound = errors.New("btf: not found")

// KernelPath is where a running kernel exposes its own BTF.
const KernelPath = "/sys/kernel/btf/vmlinux"

// maxFileSize bounds what LoadFile reads, compressed or not. A vmlinux ELF
// with debug info can be large, but the .BTF of even those is a few MiB; the
// bound only stops a decompression bomb.
const maxFileSize = 4 << 30

// LoadFile reads BTF from path: a raw BTF blob (such as [KernelPath] or the
// output of "bpftool btf dump file ... format raw" redirected to a file), or
// an ELF file with a .BTF section (a vmlinux or a clang object). A file
// compressed with gzip is decompressed first.
func LoadFile(path string) (*Spec, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("btf: %s: %w", path, err)
		}
		data, err = io.ReadAll(io.LimitReader(zr, maxFileSize))
		if err != nil {
			return nil, fmt.Errorf("btf: %s: %w", path, err)
		}
	}
	var spec *Spec
	if bytes.HasPrefix(data, []byte(elf.ELFMAG)) {
		f, err := elf.NewFile(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("btf: %s: %w", path, err)
		}
		defer func() { _ = f.Close() }()
		spec, err = FromELF(f)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return spec, nil
	}
	spec, err = Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return spec, nil
}

// LoadKernel reads the BTF of the running kernel from [KernelPath].
func LoadKernel() (*Spec, error) {
	return LoadFile(KernelPath)
}

// FromELF parses the .BTF section of f. It returns an error wrapping
// [ErrNotFound] when f has none.
func FromELF(f *elf.File) (*Spec, error) {
	s := f.Section(".BTF")
	if s == nil || s.Type == elf.SHT_NOBITS {
		return nil, fmt.Errorf("%w: no .BTF section", ErrNotFound)
	}
	data, err := s.Data()
	if err != nil {
		return nil, fmt.Errorf("btf: read .BTF: %w", err)
	}
	return Parse(data)
}

// TypesByName returns the types named name, of kind k, in ID order. A
// kernel's BTF can hold several types of one name and kind. It returns nil
// when there is none. The first call builds an index of every type name;
// later calls cost a map lookup.
func (b *Spec) TypesByName(name string, k Kind) []*Type {
	if b == nil || name == "" {
		return nil
	}
	b.namesOnce.Do(func() {
		b.names = make(map[string][]uint32, len(b.Types)/2)
		for i := 1; i < len(b.Types); i++ {
			if n := b.Types[i].Name; n != "" {
				b.names[n] = append(b.names[n], uint32(i))
			}
		}
	})
	var out []*Type
	for _, id := range b.names[name] {
		if t := &b.Types[id]; t.Kind == k {
			out = append(out, t)
		}
	}
	return out
}

// Raw returns the BTF as it was parsed, in its original byte order: what a
// loader passes to the kernel with BPF_BTF_LOAD. The slice is shared with the
// Spec and must not be modified.
func (b *Spec) Raw() []byte {
	return b.raw
}
