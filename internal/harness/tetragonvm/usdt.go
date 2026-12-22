package tetragonvm

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"os"
	"slices"

	"github.com/tehmaze/bpf/internal/harness/tetragonvm/workload"
)

const (
	// probeSection and probeOwner name the notes of USDT probes, which have
	// type probeType.
	probeSection = ".note.stapsdt"
	probeOwner   = "stapsdt"
	probeType    = 3
)

// probeSites are the instructions at the end of a function with a probe site:
// the NOP a probe goes on, and the return.
var probeSites = map[elf.Machine][]byte{
	elf.EM_X86_64:  {0x90, 0xc3},
	elf.EM_AARCH64: {0x1f, 0x20, 0x03, 0xd5, 0xc0, 0x03, 0x5f, 0xd6},
}

// addProbes adds a section with the notes of probes to the ELF file at path. The
// section goes to the end of the file, with new section headers, so that nothing
// that is loaded moves.
func addProbes(path string, probes []workload.Probe) error {
	if len(probes) == 0 {
		return nil
	}

	data, err := os.ReadFile(path) //nolint:gosec // the file the caller built.
	if err != nil {
		return err
	}

	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return err
	}

	if f.Class != elf.ELFCLASS64 || f.ByteOrder != binary.LittleEndian {
		return fmt.Errorf("%s is not a 64-bit little-endian ELF file", path)
	}

	var notes []byte

	for _, p := range probes {
		addr, err := probeSite(f, p.Symbol)
		if err != nil {
			return err
		}

		notes = append(notes, probeNote(addr, p)...)
	}

	out, err := addSection(data, probeSection, notes)
	if err != nil {
		return err
	}

	return os.WriteFile(path, out, 0o755) //nolint:gosec // a program.
}

// probeSite is the address of the probe site in the function name.
func probeSite(f *elf.File, name string) (uint64, error) {
	syms, err := f.Symbols()
	if err != nil {
		return 0, err
	}

	i := slices.IndexFunc(syms, func(s elf.Symbol) bool { return s.Name == name })
	if i < 0 {
		return 0, fmt.Errorf("no function %s", name)
	}

	sym := syms[i]
	if int(sym.Section) >= len(f.Sections) {
		return 0, fmt.Errorf("%s has no section", name)
	}

	sec := f.Sections[sym.Section]
	code := make([]byte, sym.Size)

	if _, err := sec.ReadAt(code, int64(sym.Value-sec.Addr)); err != nil { //nolint:gosec // inside the section.
		return 0, fmt.Errorf("read %s: %w", name, err)
	}

	site := probeSites[f.Machine]

	at := bytes.LastIndex(code, site)
	if site == nil || at < 0 {
		return 0, fmt.Errorf("%s has no probe site", name)
	}

	return sym.Value + uint64(at), nil //nolint:gosec // not negative.
}

// probeNote is the note of a probe at addr: its address, no base address and no
// semaphore, and three strings.
func probeNote(addr uint64, p workload.Probe) []byte {
	le := binary.LittleEndian
	desc := le.AppendUint64(nil, addr)
	desc = append(desc, make([]byte, 16)...)

	for _, s := range []string{p.Provider, p.Name, p.Args} {
		desc = append(append(desc, s...), 0)
	}

	owner := append([]byte(probeOwner), 0)

	note := le.AppendUint32(nil, uint32(len(owner))) //nolint:gosec // short.
	note = le.AppendUint32(note, uint32(len(desc)))  //nolint:gosec // short.
	note = le.AppendUint32(note, probeType)

	return append(append(note, pad(owner, 4)...), pad(desc, 4)...)
}

func pad(b []byte, n int) []byte {
	for len(b)%n != 0 {
		b = append(b, 0)
	}

	return b
}

// addSection appends a note section to a 64-bit little-endian ELF file.
func addSection(data []byte, name string, content []byte) ([]byte, error) {
	var (
		h  elf.Header64
		le = binary.LittleEndian
	)

	if err := binary.Read(bytes.NewReader(data), le, &h); err != nil {
		return nil, err
	}

	shs := make([]elf.Section64, h.Shnum)
	if h.Shoff > uint64(len(data)) || int(h.Shstrndx) >= len(shs) {
		return nil, fmt.Errorf("no section headers")
	}

	if err := binary.Read(bytes.NewReader(data[h.Shoff:]), le, shs); err != nil {
		return nil, err
	}

	str := &shs[h.Shstrndx]
	if str.Off+str.Size > uint64(len(data)) {
		return nil, fmt.Errorf("the section names are outside the file")
	}

	names := append(append(slices.Clone(data[str.Off:str.Off+str.Size]), name...), 0)
	out := pad(slices.Clone(data), 8)

	shs = append(shs, elf.Section64{
		Name: uint32(str.Size), Type: uint32(elf.SHT_NOTE), //nolint:gosec // small.
		Off: uint64(len(out)), Size: uint64(len(content)), Addralign: 4,
	})
	str = &shs[h.Shstrndx]

	out = append(out, content...)
	str.Off, str.Size = uint64(len(out)), uint64(len(names))
	out = pad(append(out, names...), 8)

	h.Shoff, h.Shnum = uint64(len(out)), h.Shnum+1

	var buf bytes.Buffer
	if err := binary.Write(&buf, le, shs); err != nil {
		return nil, err
	}

	out = append(out, buf.Bytes()...)

	buf.Reset()

	if err := binary.Write(&buf, le, h); err != nil {
		return nil, err
	}

	copy(out, buf.Bytes())

	return out, nil
}
