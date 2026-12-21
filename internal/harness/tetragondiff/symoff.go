package tetragondiff

import (
	"debug/elf"
	"debug/gosym"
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
	addr, err := symbolAddress(f, sym)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", path, err)
	}
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD && addr >= p.Vaddr && addr < p.Vaddr+p.Filesz {
			return addr - p.Vaddr + p.Off, nil
		}
	}
	return 0, fmt.Errorf("the symbol %s of %s is in no loadable segment", sym, path)
}

// symbolAddress is the virtual address of the function sym: from the symbol
// table, and for a program that was stripped from the function table of a Go
// program (.gopclntab), which the Go runtime needs and so stays.
func symbolAddress(f *elf.File, sym string) (uint64, error) {
	if syms, err := f.Symbols(); err == nil {
		for _, s := range syms {
			if s.Name == sym && elf.ST_TYPE(s.Info) == elf.STT_FUNC && s.Value != 0 {
				return s.Value, nil
			}
		}
	}
	pcln, text := f.Section(".gopclntab"), f.Section(".text")
	if pcln == nil || text == nil {
		return 0, fmt.Errorf("no function %s in the symbol table, and no Go function table", sym)
	}
	data, err := pcln.Data()
	if err != nil {
		return 0, err
	}
	tab, err := gosym.NewTable(nil, gosym.NewLineTable(data, text.Addr))
	if err != nil {
		return 0, fmt.Errorf("the Go function table: %w", err)
	}
	fn := tab.LookupFunc(sym)
	if fn == nil {
		return 0, fmt.Errorf("no function %s", sym)
	}
	return fn.Entry, nil
}
