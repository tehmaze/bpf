package main

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// oracleDir holds what real kernels said about the programs of the clang
// fixtures and of the kernel's selftests.
const oracleDir = "../../ebpf/verifier/testdata/oracle"

// recorded is a table of the oracle: a cell per case and kernel.
type recorded struct {
	kernels []string
	cells   map[string][]string
}

// readRecorded reads the rows of suite from a table.
func readRecorded(t *testing.T, file, suite string) recorded {
	t.Helper()

	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}

	r := recorded{cells: map[string][]string{}}

	for l := range strings.Lines(string(data)) {
		f := strings.Split(strings.TrimRight(l, "\n"), "\t")

		switch f[0] {
		case "#suite":
			r.kernels = f[2:]
		case suite:
			if len(f[2:]) != len(r.kernels) {
				t.Fatalf("%s: %s has %d cells for %d kernels", file, f[1], len(f[2:]), len(r.kernels))
			}

			r.cells[f[1]] = f[2:]
		}
	}

	if len(r.kernels) == 0 || len(r.cells) == 0 {
		t.Fatalf("%s: no rows of %s", file, suite)
	}

	return r
}

// disagrees compares a verdict of the command with the cell of the kernel: A
// for accepted, R for refused, or I for a load that says nothing. It returns what is wrong, or "". An unverified program contradicts nothing, and
// neither does an I.
func disagrees(got verdict, cell string) string {
	switch {
	case got == accepted && strings.HasPrefix(cell, "R"),
		got == refused && cell == "A",
		got != accepted && got != refused && got != unverified:
		return fmt.Sprintf("%s, the kernel said %s", got, cell)
	}

	return ""
}

// TestDisagrees shows that the comparison of the tests below can fail.
func TestDisagrees(t *testing.T) {
	for _, tt := range []struct {
		got  verdict
		cell string
		bad  bool
	}{
		{accepted, "A", false},
		{refused, "R:back-edge", false},
		{unverified, "A", false},
		{unverified, "R:back-edge", false},
		{accepted, "I:map-create-failed", false},
		{accepted, "R:back-edge", true},
		{refused, "A", true},
		{"", "A", true},
	} {
		if msg := disagrees(tt.got, tt.cell); (msg != "") != tt.bad {
			t.Errorf("disagrees(%q, %q) = %q", tt.got, tt.cell, msg)
		}
	}
}

// answers are the results of the programs of an object, one per kernel.
type answers struct {
	Programs []programAnswers
}

type programAnswers struct {
	Name    string
	Results []answer
}

type answer struct {
	Kernel string
	result
}

// judgeAll returns the results of the command for an object on every kernel.
func judgeAll(t *testing.T, data []byte, kernels []string) answers {
	t.Helper()

	c, err := load("-", bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}

	all := answers{Programs: make([]programAnswers, len(c.Programs))}

	for _, k := range kernels {
		target, err := parseTarget(k)
		if err != nil {
			t.Fatal(err)
		}

		for i, p := range newReport(c, c.Programs, target).Programs {
			all.Programs[i].Name = p.Name
			all.Programs[i].Results = append(all.Programs[i].Results, answer{target.Name, p.Result})
		}
	}

	return all
}

// readMessages reads the messages the kernels gave for the programs of suite,
// by case and kernel series.
func readMessages(t *testing.T, suite string) map[[2]string]string {
	t.Helper()

	data, err := os.ReadFile(filepath.Join(oracleDir, "messages.tsv"))
	if err != nil {
		t.Fatal(err)
	}

	out := map[[2]string]string{}

	for l := range strings.Lines(string(data)) {
		if f := strings.SplitN(strings.TrimRight(l, "\n"), "\t", 4); f[0] == suite {
			out[[2]string{f[1], f[2]}] = f[3]
		}
	}

	return out
}

// TestClangFixtures compares the command with the recorded verdicts of the
// kernels on the clang fixtures, and the refused instruction with the one that
// the kernel named. The kernels refused every fixture, for the relocations are
// not applied, so the test covers refusals only.
func TestClangFixtures(t *testing.T) {
	rec := readRecorded(t, oracleDir+"/verdicts.tsv", "verifier-clang")
	messages := readMessages(t, "verifier-clang")
	located := 0

	for name, cells := range rec.cells {
		code, err := os.ReadFile(filepath.Join("../../ebpf/testdata/clang", name+".bin"))
		if err != nil {
			t.Fatal(err)
		}

		// The kernels were given the fixtures with these types.
		section := "socket"
		if strings.HasSuffix(name, ".tc") {
			section = "tc"
		}

		// The calls of these fixtures lead to code that is no function of the
		// object, which leaves them without a verdict.
		want := refused
		if strings.HasPrefix(name, "call.") {
			want = unverified
		}

		for i, r := range judgeAll(t, buildObject(section, code), rec.kernels).Programs[0].Results {
			if msg := disagrees(r.Verdict, cells[i]); msg != "" || r.Verdict != want {
				t.Errorf("%s on %s: %s, want %s: %s (%s)", name, r.Kernel, r.Verdict, want, msg, r.Reason)
			}

			series := rec.kernels[i][:strings.LastIndex(rec.kernels[i], ".")]

			var insn int
			if _, err := fmt.Sscanf(messages[[2]string{name, series}], "insn %d:", &insn); err != nil || want != refused {
				continue // the kernel named no instruction
			}

			located++

			if r.Insn != insn {
				t.Errorf("%s on %s: refused at %d (%s), the kernel said insn %d", name, r.Kernel, r.Insn, r.Reason, insn)
			}
		}
	}

	if located == 0 {
		t.Error("no message of a kernel names an instruction")
	}
}

// TestObjects compares the command with what the kernels said about the
// objects of ebpf/testdata, accepted programs among them.
func TestObjects(t *testing.T) {
	rec := readRecorded(t, "testdata/verdicts.tsv", "objects")
	reports := map[string]answers{}
	counts := map[verdict]int{}

	for name, cells := range rec.cells {
		file, prog, _ := strings.Cut(name, ":")

		if _, ok := reports[file]; !ok {
			data, err := os.ReadFile(filepath.Join("../../ebpf/testdata", file))
			if err != nil {
				t.Fatal(err)
			}

			reports[file] = judgeAll(t, data, rec.kernels)
		}

		i := slices.IndexFunc(reports[file].Programs, func(p programAnswers) bool { return p.Name == prog })
		if i < 0 {
			t.Errorf("%s: no such program", name)

			continue
		}

		for k, r := range reports[file].Programs[i].Results {
			counts[r.Verdict]++

			if msg := disagrees(r.Verdict, cells[k]); msg != "" {
				t.Errorf("%s on %s: %s (%s)", name, r.Kernel, msg, r.Reason)
			}

			// The programs of netprog need nothing but the object.
			if strings.HasPrefix(file, "netprog/") && r.Verdict != accepted {
				t.Errorf("%s on %s: %s (%s), want accepted", name, r.Kernel, r.Verdict, r.Reason)
			}
		}
	}

	t.Logf("%v", counts)

	if counts[refused] == 0 {
		t.Error("no program is refused")
	}
}

// strictCase is a program that the kernels were given with
// BPF_F_STRICT_ALIGNMENT, a load flag that an object cannot ask for.
const strictCase = "verifier_direct_packet_access.bpf.o:packet_access_test17_pruning_alignment"

// TestSelftests compares the command with the recorded verdicts of the kernels
// on the programs of the kernel's BPF selftests, accepted ones among them. The
// objects are GPL and not in the repository: the test runs when
// BPF_SELFTESTS_DIR names a directory with them.
func TestSelftests(t *testing.T) {
	dir := os.Getenv("BPF_SELFTESTS_DIR")
	if dir == "" {
		t.Skip("BPF_SELFTESTS_DIR is not set")
	}

	rec := readRecorded(t, oracleDir+"/verdicts.tsv", "selftests")
	gaps := readRecorded(t, oracleDir+"/known_gaps.tsv", "selftests")
	files := map[string]bool{}

	for name := range rec.cells {
		file, _, _ := strings.Cut(name, ":")
		files[file] = true
	}

	counts := map[verdict]int{}

	for file := range files {
		data, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			t.Log(err) // an older build of the selftests has fewer files

			continue
		}

		for _, p := range judgeAll(t, data, rec.kernels).Programs {
			name := file + ":" + p.Name
			if name == strictCase {
				continue
			}

			cells, ok := rec.cells[name]
			if !ok {
				continue
			}

			for i, r := range p.Results {
				msg := disagrees(r.Verdict, cells[i])

				// The verifier package lists the cells it gets wrong.
				if g := gaps.cells[name]; msg != "" && g != nil && slices.Contains([]string{"U", "x"}, g[i]) {
					continue
				}

				if msg != "" {
					t.Errorf("%s on %s: %s (%s)", name, r.Kernel, msg, r.Reason)
				}

				counts[r.Verdict]++
			}
		}
	}

	t.Logf("%v", counts)

	if counts[accepted] == 0 || counts[refused] == 0 {
		t.Errorf("verdicts %v: want accepted and refused programs", counts)
	}
}

// buildObject returns a little-endian BPF object with one function, prog, in
// the given section.
func buildObject(section string, code []byte) []byte {
	const (
		headerSize  = 64
		symbolSize  = 24
		machineBPF  = 247
		globalFunc  = byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_FUNC)
		license     = "GPL\x00"
		symbolNames = "\x00prog\x00"
	)

	var (
		body     bytes.Buffer
		names    = []byte{0}
		sections = []elf.Section64{{}}
	)

	add := func(name string, s elf.Section64, data []byte) {
		for body.Len()%8 != 0 {
			body.WriteByte(0)
		}

		s.Name = uint32(len(names))
		s.Off = uint64(headerSize + body.Len())
		s.Size = uint64(len(data))
		names = append(append(names, name...), 0)
		sections = append(sections, s)

		body.Write(data)
	}

	symbols, _ := binary.Append(make([]byte, symbolSize), binary.LittleEndian, elf.Sym64{
		Name: 1, Info: globalFunc, Shndx: 1, Size: uint64(len(code)),
	})

	exec := uint64(elf.SHF_ALLOC | elf.SHF_EXECINSTR)
	add(section, elf.Section64{Type: uint32(elf.SHT_PROGBITS), Flags: exec, Addralign: 8}, code)
	add("license", elf.Section64{Type: uint32(elf.SHT_PROGBITS), Flags: uint64(elf.SHF_ALLOC), Addralign: 1}, []byte(license))
	add(".symtab", elf.Section64{Type: uint32(elf.SHT_SYMTAB), Link: 4, Info: 1, Entsize: symbolSize, Addralign: 8}, symbols)
	add(".strtab", elf.Section64{Type: uint32(elf.SHT_STRTAB), Addralign: 1}, []byte(symbolNames))
	add(".shstrtab", elf.Section64{Type: uint32(elf.SHT_STRTAB), Addralign: 1}, append(slices.Clone(names), ".shstrtab\x00"...))

	for body.Len()%8 != 0 {
		body.WriteByte(0)
	}

	header := elf.Header64{
		Type: uint16(elf.ET_REL), Machine: machineBPF, Version: 1, Ehsize: headerSize,
		Shoff: uint64(headerSize + body.Len()), Shentsize: 64, Shnum: uint16(len(sections)), Shstrndx: 5,
	}
	copy(header.Ident[:], elf.ELFMAG)
	header.Ident[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	header.Ident[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	header.Ident[elf.EI_VERSION] = byte(elf.EV_CURRENT)

	out, _ := binary.Append(nil, binary.LittleEndian, header)
	out = append(out, body.Bytes()...)
	out, _ = binary.Append(out, binary.LittleEndian, sections)

	return out
}
