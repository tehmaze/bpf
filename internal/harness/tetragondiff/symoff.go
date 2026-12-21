package tetragondiff

import (
	"debug/elf"
	"fmt"
)

// SymbolOffset returns the offset in the file at path of the function called
// sym, which is where a uprobe on it attaches: the virtual address of the
// symbol less the address of the loadable segment that holds it, plus the
// offset of that segment in the file.
func SymbolOffset(path, sym string) (uint64, error) {
	f, err := elf.Open(path)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	syms, err := f.Symbols()
	if err != nil {
		return 0, fmt.Errorf("%s has no symbol table: %w", path, err)
	}
	for _, s := range syms {
		if s.Name != sym || elf.ST_TYPE(s.Info) != elf.STT_FUNC || s.Value == 0 {
			continue
		}
		for _, p := range f.Progs {
			if p.Type == elf.PT_LOAD && s.Value >= p.Vaddr && s.Value < p.Vaddr+p.Filesz {
				return s.Value - p.Vaddr + p.Off, nil
			}
		}
		return 0, fmt.Errorf("the symbol %s of %s is in no loadable segment", sym, path)
	}
	return 0, fmt.Errorf("%s has no function %s", path, sym)
}
