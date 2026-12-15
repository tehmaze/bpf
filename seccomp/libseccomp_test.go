package seccomp

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
)

const fixtureDir = "../testdata/seccomp"

// goldenCase is one line of a .golden file: an input and libseccomp's
// scmp_bpf_sim verdict for it.
type goldenCase struct {
	line int
	d    bpf.SeccompData
	text string
	want uint32
	mask uint32
}

func parseWant(t testing.TB, s string) (want, mask uint32) {
	t.Helper()
	name, arg, hasArg := strings.Cut(s, "(")
	var data uint64
	if hasArg {
		var err error
		if data, err = strconv.ParseUint(strings.TrimSuffix(arg, ")"), 10, 16); err != nil {
			t.Fatalf("bad action %q: %v", s, err)
		}
	}
	switch name {
	case "ALLOW":
		return bpf.SeccompRetAllow, ^uint32(0)
	case "ERRNO":
		return bpf.SeccompRetErrno | uint32(data), ^uint32(0)
	case "KILL_PROCESS":
		return bpf.SeccompRetKillProcess, ^uint32(0)
	case "KILL", "KILL_THREAD":
		return bpf.SeccompRetKillThread, ^uint32(0)
	case "TRAP": // the simulator does not print the data
		return bpf.SeccompRetTrap, bpf.SeccompRetActionFull
	case "TRACE":
		return bpf.SeccompRetTrace | uint32(data), ^uint32(0)
	case "LOG":
		return bpf.SeccompRetLog, ^uint32(0)
	}
	t.Fatalf("unknown action %q", s)
	return 0, 0
}

func loadGolden(t testing.TB, name string) []goldenCase {
	t.Helper()
	text, err := os.ReadFile(filepath.Join(fixtureDir, name+".golden"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []goldenCase
	for i, line := range strings.Split(strings.TrimSpace(string(text)), "\n") {
		f := strings.Fields(line)
		if len(f) != 10 {
			t.Fatalf("%s.golden line %d: want 10 fields, got %d", name, i+1, len(f))
		}
		var v [9]uint64
		for j := range v {
			if j == 1 {
				nr, err := strconv.ParseInt(f[j], 0, 32)
				if err != nil {
					t.Fatalf("%s.golden line %d: %v", name, i+1, err)
				}
				v[j] = uint64(nr)
				continue
			}
			if v[j], err = strconv.ParseUint(f[j], 0, 64); err != nil {
				t.Fatalf("%s.golden line %d: %v", name, i+1, err)
			}
		}
		c := goldenCase{line: i + 1, text: line}
		c.d = bpf.SeccompData{NR: int32(v[1]), Arch: uint32(v[0]), InstructionPointer: v[2]}
		copy(c.d.Args[:], v[3:])
		c.want, c.mask = parseWant(t, f[9])
		cases = append(cases, c)
	}
	return cases
}

func loadBin(t testing.TB, name string) []bpf.RawInstruction {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(fixtureDir, name+".bin"))
	if err != nil {
		t.Fatal(err)
	}
	prog, err := bpf.Decode(raw, binary.LittleEndian)
	if err != nil {
		t.Fatal(err)
	}
	return prog
}

func fixtureNames(t testing.TB) []string {
	t.Helper()
	bins, _ := filepath.Glob(filepath.Join(fixtureDir, "*.bin"))
	if len(bins) == 0 {
		t.Fatal("no fixtures")
	}
	var names []string
	for _, b := range bins {
		names = append(names, strings.TrimSuffix(filepath.Base(b), ".bin"))
	}
	return names
}

func newSeccompVM(t testing.TB, prog []bpf.RawInstruction) *bpf.VM {
	t.Helper()
	vm, err := bpf.NewRaw(prog, bpf.WithSeccomp(binary.LittleEndian))
	if err != nil {
		t.Fatal(err)
	}
	return vm
}

// checkVM runs prog on every golden case and compares with libseccomp.
func checkVM(t *testing.T, what string, prog []bpf.RawInstruction, cases []goldenCase) {
	t.Helper()
	vm := newSeccompVM(t, prog)
	bad := 0
	for _, c := range cases {
		d := c.d
		got, err := vm.RunSeccomp(&d)
		if err != nil {
			t.Fatal(err)
		}
		if got&c.mask != c.want&c.mask {
			if bad++; bad <= 5 {
				t.Errorf("%s: line %d (%s): got %#x, libseccomp wants %#x", what, c.line, c.text, got, c.want)
			}
		}
	}
	if bad > 5 {
		t.Errorf("%s: %d mismatches in total", what, bad)
	}
}

func checkEvaluate(t *testing.T, what string, p *Policy, cases []goldenCase) {
	t.Helper()
	bad := 0
	for _, c := range cases {
		d := c.d
		got := uint32(p.Evaluate(Arch(d.Arch), &d))
		if got&c.mask != c.want&c.mask {
			if bad++; bad <= 5 {
				t.Errorf("%s: line %d (%s): got %#x, libseccomp wants %#x", what, c.line, c.text, got, c.want)
			}
		}
	}
	if bad > 5 {
		t.Errorf("%s: %d mismatches in total", what, bad)
	}
}

// TestLibseccompBinOnVM runs libseccomp's exported programs on our VM
// against scmp_bpf_sim's verdicts.
func TestLibseccompBinOnVM(t *testing.T) {
	for _, name := range fixtureNames(t) {
		t.Run(name, func(t *testing.T) {
			cases := loadGolden(t, name)
			checkVM(t, "libseccomp program", loadBin(t, name), cases)
			t.Logf("%d cases", len(cases))
		})
	}
}

// TestLibseccompDecompile decompiles libseccomp's programs and checks the
// policy, evaluated and recompiled, against the simulator.
func TestLibseccompDecompile(t *testing.T) {
	for _, name := range fixtureNames(t) {
		t.Run(name, func(t *testing.T) {
			cases := loadGolden(t, name)
			prog := loadBin(t, name)
			p, err := Decompile(prog)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("%d instructions -> %d arches, %d rules, default %v, bad-arch %v", len(prog), len(p.Arches), len(p.Rules), p.DefaultAction, p.BadArchAction)
			checkEvaluate(t, "Evaluate(Decompile)", p, cases)
			out, err := p.CompileWith(CompileOptions{ByteOrder: binary.LittleEndian})
			if err != nil {
				t.Fatal(err)
			}
			checkVM(t, "Compile(Decompile)", out, cases)
		})
	}
}

// TestLibseccompOCI compiles each fixture's OCI description and checks it
// against the simulator: the bytecode differs from libseccomp's, only the
// behaviour must match.
func TestLibseccompOCI(t *testing.T) {
	for _, name := range fixtureNames(t) {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join(fixtureDir, name+".oci.json"))
			if err != nil {
				t.Fatal(err)
			}
			p, err := ParseOCI(data)
			if err != nil {
				t.Fatal(err)
			}
			cases := loadGolden(t, name)
			checkEvaluate(t, "Evaluate(ParseOCI)", p, cases)
			out, err := p.CompileWith(CompileOptions{ByteOrder: binary.LittleEndian})
			if err != nil {
				t.Fatal(err)
			}
			checkVM(t, "Compile(ParseOCI)", out, cases)
		})
	}
}
