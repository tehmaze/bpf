package lint

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// maxProbeArgs is the number of arguments of a USDT probe Tetragon has room for.
const maxProbeArgs = 12

// probeSite is one place in a binary that has a USDT probe. A probe can be at
// several.
type probeSite struct {
	provider, name string

	// args is the description of the arguments, such as "-4@%edi 8@(%rsp)".
	args string
}

// probeArg is an argument of a probe as Tetragon reads it.
type probeArg struct {
	text string

	// zero is set when Tetragon does not know the form of the argument and reads
	// it as 0.
	zero bool

	// memory is set when the argument is in memory at a register plus an
	// offset, the only form a Set can write.
	memory bool

	// size is the size in bytes.
	size int
}

// readProbes returns the USDT probes that the ELF notes of a binary describe,
// and the architecture of the binary as a kernel profile names it.
func readProbes(r io.ReaderAt) (string, []probeSite, error) {
	f, err := elf.NewFile(r)
	if err != nil {
		return "", nil, err
	}

	var sites []probeSite

	for _, sec := range f.Sections {
		if sec.Type != elf.SHT_NOTE {
			continue
		}

		data, err := sec.Data()
		if err != nil {
			return "", nil, fmt.Errorf("section %s: %w", sec.Name, err)
		}

		s, err := readNotes(data, f.ByteOrder)
		if err != nil {
			return "", nil, fmt.Errorf("section %s: %w", sec.Name, err)
		}

		sites = append(sites, s...)
	}

	arch := f.Machine.String()

	switch f.Machine { //nolint:exhaustive // the others keep their ELF name.
	case elf.EM_X86_64:
		arch = "x86_64"
	case elf.EM_AARCH64:
		arch = "arm64"
	}

	return arch, sites, nil
}

const (
	noteHeader = 12

	// probeNoteType is the type of the notes named stapsdt.
	probeNoteType = 3

	// probeAddrs is the size of the three addresses before the strings: the
	// probe, the link-time base and the semaphore.
	probeAddrs = 24
)

var errNote = errors.New("a note is cut short")

// readNotes returns the USDT probes in the data of a note section.
func readNotes(data []byte, order binary.ByteOrder) ([]probeSite, error) {
	var sites []probeSite

	for len(data) > 0 {
		if len(data) < noteHeader {
			return nil, errNote
		}

		nameLen, descLen, typ := order.Uint32(data), order.Uint32(data[4:]), order.Uint32(data[8:])
		data = data[noteHeader:]

		name, rest, ok := cutPadded(data, nameLen)
		if !ok {
			return nil, errNote
		}

		desc, rest, ok := cutPadded(rest, descLen)
		if !ok {
			return nil, errNote
		}

		data = rest

		if typ != probeNoteType || string(bytes.TrimRight(name, "\x00")) != "stapsdt" {
			continue
		}

		if len(desc) < probeAddrs {
			return nil, errNote
		}

		fields := bytes.SplitN(desc[probeAddrs:], []byte{0}, 4)
		if len(fields) < 4 {
			return nil, errNote
		}

		sites = append(sites, probeSite{provider: string(fields[0]), name: string(fields[1]), args: string(fields[2])})
	}

	return sites, nil
}

// cutPadded returns the first n bytes of data, and what follows them and their
// padding to 4 bytes.
func cutPadded(data []byte, n uint32) (field, rest []byte, ok bool) {
	padded := (uint64(n) + 3) &^ 3
	if padded > uint64(len(data)) {
		return nil, nil, false
	}

	return data[:n], data[padded:], true
}

// argForm is a form of an argument that Tetragon reads: SIZE@VALUE. The named
// groups are the size and the registers of the value.
type argForm struct {
	re     *regexp.Regexp
	memory bool
}

func form(value string, memory bool) argForm {
	return argForm{re: regexp.MustCompile(`^(?P<size>[+-]?[0-9]+)@` + value), memory: memory}
}

// The forms by architecture, in the order they are tried. Like Tetragon's, they
// do not look at what follows the value.
var (
	formsX86 = []argForm{
		form(`(?:[+-]?[0-9]+)?\(%(?P<reg>[^,) ]*),%(?P<index>[^,) ]*)`, false),
		form(`(?:[+-]?[0-9]+)?\(%(?P<reg>[^,) ]*)`, true),
		form(`%(?P<reg>[^,) ]*)`, false),
		form(`\$[+-]?[0-9]+`, false),
	}

	formsARM64 = []argForm{
		form(`[+-]?[0-9]+`, false),
		form(`\[(?P<reg>[^,\] ]*),[+-]?[0-9]+`, true),
		form(`\[(?P<reg>[^,\] ]*),(?P<index>[^,\] ]*)`, false),
		form(`\[(?P<reg>[^,\] ]*)`, true),
		form(`(?P<reg>[^,\] ]+)`, false),
	}

	spaceInBrackets = regexp.MustCompile(`\[[^\]]*\]`)
)

// probeArgs reads the description of the arguments of a probe as Tetragon does.
// It stops at an argument of a known form whose register or size Tetragon does
// not know: that argument and the ones after it do not exist for a policy.
func probeArgs(arch, desc string) []probeArg {
	forms, regs := formsX86, registersX86
	if arch == "arm64" {
		forms, regs = formsARM64, registersARM64
	}

	desc = spaceInBrackets.ReplaceAllStringFunc(desc, func(s string) string { return strings.ReplaceAll(s, " ", "") })

	var out []probeArg

	for _, text := range strings.Fields(desc) {
		if len(out) == maxProbeArgs {
			break
		}

		a, ok := readArg(text, forms, regs)
		if !ok {
			break
		}

		out = append(out, a)
	}

	return out
}

// readArg reads one argument. It returns false for an unknown register or size.
func readArg(text string, forms []argForm, regs []string) (probeArg, bool) {
	a := probeArg{text: text}

	for _, f := range forms {
		m := f.re.FindStringSubmatch(text)
		if m == nil {
			continue
		}

		for i, group := range f.re.SubexpNames() {
			switch group {
			case "size":
				a.size, _ = strconv.Atoi(strings.TrimLeft(m[i], "+-"))
			case "reg", "index":
				if !slices.Contains(regs, m[i]) {
					return a, false
				}
			}
		}

		a.memory = f.memory

		return a, slices.Contains([]int{1, 2, 4, 8}, a.size)
	}

	a.zero = true

	return a, true
}
