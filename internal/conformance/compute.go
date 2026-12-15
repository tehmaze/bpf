package conformance

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
)

// ComputeInput is one golden vector of a compute program.
type ComputeInput struct {
	// Mem is the input memory (r1 = pointer, r2 = length); empty for "-".
	Mem []byte

	// Result is the expected r0.
	Result uint64

	// MemAfter is the expected memory after the run, valid when
	// HasMemAfter is set (programs that modify their input).
	MemAfter    []byte
	HasMemAfter bool
}

// ComputeCase is one compute program built for one CPU version, with the
// golden vectors shared by every CPU version of the program.
type ComputeCase struct {
	// Name is the program name, for example "crc32".
	Name string

	// CPU is the clang -mcpu value: "v1" to "v4".
	CPU     string
	Program []ebpf.Instruction
	Inputs  []ComputeInput
}

// LoadCompute loads every <name>.<cpu>.bin in dir (little-endian bytecode)
// together with <name>.golden. See ebpf/testdata/compute/README.md for the
// golden format. Cases are sorted by name, then CPU.
func LoadCompute(dir string) ([]ComputeCase, error) {
	bins, err := filepath.Glob(filepath.Join(dir, "*.*.bin"))
	if err != nil {
		return nil, err
	}
	if len(bins) == 0 {
		return nil, fmt.Errorf("conformance: no compute .bin files in %s", dir)
	}
	sort.Strings(bins)
	goldens := map[string][]ComputeInput{}
	var cases []ComputeCase
	for _, f := range bins {
		base := strings.TrimSuffix(filepath.Base(f), ".bin")
		i := strings.LastIndexByte(base, '.')
		if i < 0 {
			return nil, fmt.Errorf("conformance: %s: name is not <name>.<cpu>.bin", f)
		}
		name, cpu := base[:i], base[i+1:]
		inputs, ok := goldens[name]
		if !ok {
			if inputs, err = loadGolden(filepath.Join(dir, name+".golden")); err != nil {
				return nil, err
			}
			goldens[name] = inputs
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		prog, err := ebpf.Decode(raw, binary.LittleEndian)
		if err != nil {
			return nil, fmt.Errorf("conformance: %s: %w", f, err)
		}
		cases = append(cases, ComputeCase{Name: name, CPU: cpu, Program: prog, Inputs: inputs})
	}
	return cases, nil
}

func decodeHex(s string) ([]byte, error) {
	if s == "-" {
		return nil, nil
	}
	return hex.DecodeString(s)
}

func loadGolden(path string) ([]ComputeInput, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []ComputeInput
	for n, line := range strings.Split(string(b), "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) < 2 || len(f) > 3 {
			return nil, fmt.Errorf("conformance: %s:%d: want 2 or 3 fields, got %d", path, n+1, len(f))
		}
		var in ComputeInput
		if in.Mem, err = decodeHex(f[0]); err != nil {
			return nil, fmt.Errorf("conformance: %s:%d: input: %w", path, n+1, err)
		}
		if in.Result, err = strconv.ParseUint(strings.TrimPrefix(f[1], "0x"), 16, 64); err != nil {
			return nil, fmt.Errorf("conformance: %s:%d: result: %w", path, n+1, err)
		}
		if len(f) == 3 {
			if in.MemAfter, err = decodeHex(f[2]); err != nil {
				return nil, fmt.Errorf("conformance: %s:%d: mem after: %w", path, n+1, err)
			}
			in.HasMemAfter = true
		}
		out = append(out, in)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("conformance: %s: no vectors", path)
	}
	return out, nil
}

// RunCompute runs every input of every case as subtests named
// "<name>/<cpu>/<n>". exec runs the program with a private copy of mem (which
// it should leave modified in place) and returns r0. The result and, when the
// golden has it, the final memory are compared.
func RunCompute(t *testing.T, cases []ComputeCase, exec func(c ComputeCase, mem []byte) (uint64, error)) {
	t.Helper()
	for _, c := range cases {
		for i, in := range c.Inputs {
			t.Run(fmt.Sprintf("%s/%s/%d", c.Name, c.CPU, i), func(t *testing.T) {
				mem := append([]byte(nil), in.Mem...)
				got, err := exec(c, mem)
				if err != nil {
					t.Fatalf("input %x: %v", in.Mem, err)
				}
				if got != in.Result {
					t.Errorf("input %x: result = %#016x, want %#016x", in.Mem, got, in.Result)
				}
				if in.HasMemAfter && hex.EncodeToString(mem) != hex.EncodeToString(in.MemAfter) {
					t.Errorf("input %x: mem after = %x, want %x", in.Mem, mem, in.MemAfter)
				}
			})
		}
	}
}
