// Package conformance loads and runs the bpf_conformance test vectors
// (https://github.com/Alan-Jowett/bpf_conformance, vendored under
// ebpf/testdata/conformance) and the clang-compiled compute fixtures under
// ebpf/testdata/compute.
//
// The package deliberately does not import the interpreter, so it can be used
// from the interpreter's own tests: callers supply the execution function.
package conformance

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/internal/testasm"
)

// Case is one parsed .data file.
//
// Execution semantics follow the upstream runner: the program is run with r1
// pointing at a copy of Mem and r2 holding len(Mem); with no memory section
// Mem is nil and r2 is 0. The program's r0 on exit is compared as a full
// 64-bit value against Result.
type Case struct {
	// Name is the file name without the .data extension.
	Name string

	// File is the path the case was loaded from.
	File string

	// Asm is the text of the asm section ("" if absent).
	Asm string

	// Program is the program to run. It is decoded from the raw section when
	// the file has one (as upstream does), else assembled from Asm.
	Program []ebpf.Instruction

	// AsmProgram is Asm assembled; nil without an asm section. When the
	// file has a raw section it can be compared against Program.
	AsmProgram []ebpf.Instruction

	// Raw is the raw section as little-endian bytes (nil if absent).
	Raw []byte

	// Mem is the initial memory (r1 = pointer, r2 = length); nil if absent.
	Mem []byte

	// Result is the expected r0, valid when HasResult is set.
	Result    uint64
	HasResult bool

	// Error is the expected error text from an error section ("" if
	// absent). See [Run] for how it is matched.
	Error string

	// NoRegisterOffset is set when the file has a "no register offset"
	// section: upstream marks tests that do not apply to runtimes taking
	// register-offset calls/jumps; the section has no content of its own.
	NoRegisterOffset bool

	// HelperCalls is set when the program contains a call to a helper
	// (call with src 0). Upstream's reference runtime registers a set of
	// test helpers (for instance helper 5 is its "unwind" helper), so an
	// interpreter without matching helpers cannot run such cases.
	HelperCalls bool
}

// Load parses and assembles every *.data file directly inside dir, sorted by
// name. It fails on the first file that cannot be handled, naming it.
func Load(dir string) ([]Case, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.data"))
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("conformance: no .data files in %s", dir)
	}
	sort.Strings(files)
	cases := make([]Case, 0, len(files))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		c, err := Parse(strings.TrimSuffix(filepath.Base(f), ".data"), string(b))
		if err != nil {
			return nil, fmt.Errorf("conformance: %s: %w", f, err)
		}
		c.File = f
		cases = append(cases, c)
	}
	return cases, nil
}

// Parse parses the text of one .data file, mirroring upstream's
// parse_test_file: a '#' starts a comment anywhere on a line, "-- name" lines
// start sections (asm, raw, mem, result, error; "c" and "no register offset"
// are accepted and ignored), the result section's last non-empty line is the
// value (hex with a 0x prefix, otherwise decimal), mem is whitespace
// separated hex bytes, and raw is whitespace separated 64-bit words (hex with
// 0x, or decimal) each being one little-endian instruction slot. When both
// asm and raw are present raw wins, as upstream.
func Parse(name, text string) (Case, error) {
	c := Case{Name: name}
	var section string
	var asm []string
	var memToks, rawToks []string
	var result string
	for n, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		if t := strings.TrimSpace(line); strings.HasPrefix(t, "--") {
			section = strings.TrimSpace(t[2:])
			switch section {
			case "asm", "raw", "mem", "result", "error", "c":
			case "no register offset":
				c.NoRegisterOffset = true
			default:
				return c, fmt.Errorf("line %d: unknown section %q", n+1, section)
			}
			continue
		}
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		switch section {
		case "asm":
			asm = append(asm, line)
		case "result":
			result = t
		case "mem":
			memToks = append(memToks, strings.Fields(t)...)
		case "raw":
			rawToks = append(rawToks, strings.Fields(t)...)
		case "error":
			c.Error = t
		}
	}
	if c.Error == "" && result == "" {
		return c, errors.New("no result or error section")
	}
	if result != "" {
		v, err := parseResult(result)
		if err != nil {
			return c, err
		}
		c.Result, c.HasResult = v, true
	}
	for _, tok := range memToks {
		v, err := strconv.ParseUint(strings.TrimPrefix(tok, "0x"), 16, 32)
		if err != nil {
			return c, fmt.Errorf("bad mem byte %q", tok)
		}
		c.Mem = append(c.Mem, byte(v))
	}
	if len(asm) > 0 {
		c.Asm = strings.Join(asm, "\n") + "\n"
		p, err := testasm.Assemble(c.Asm)
		if err != nil {
			return c, err
		}
		c.AsmProgram = p
	}
	if len(rawToks) > 0 {
		c.Raw = make([]byte, 0, 8*len(rawToks))
		for _, tok := range rawToks {
			v, err := parseUint(tok)
			if err != nil {
				return c, fmt.Errorf("bad raw word %q", tok)
			}
			c.Raw = binary.LittleEndian.AppendUint64(c.Raw, v)
		}
		p, err := ebpf.Decode(c.Raw, binary.LittleEndian)
		if err != nil {
			return c, fmt.Errorf("raw: %w", err)
		}
		c.Program = p
	} else {
		c.Program = c.AsmProgram
	}
	if len(c.Program) == 0 {
		return c, errors.New("no instructions")
	}
	for _, ins := range c.Program {
		if ins.Op&^ebpf.Opcode(ebpf.SourceX) == ebpf.OpCall && ins.Src == ebpf.CallHelper {
			c.HelperCalls = true
		}
	}
	return c, nil
}

func parseUint(s string) (uint64, error) {
	if h, ok := strings.CutPrefix(s, "0x"); ok {
		return strconv.ParseUint(h, 16, 64)
	}
	return strconv.ParseUint(s, 10, 64)
}

func parseResult(s string) (uint64, error) {
	if strings.HasPrefix(s, "-") {
		v, err := strconv.ParseInt(s, 10, 64)
		return uint64(v), err
	}
	return parseUint(s)
}

// Run runs every case as a subtest named after the case. exec receives a copy
// of the case whose Mem is private to the call (so the program may modify it)
// and returns the program's r0 or an error.
//
// A case with an expected Error passes when exec returns any non-nil error;
// the text is not compared. Upstream compares the plugin's error string with
// the file's, but those strings name assembler or reference-runtime failures
// ("Invalid register", ...) that have no counterpart here, and the vendored
// positive suite has no error cases at all. A case with an expected Result
// passes when exec succeeds and returns exactly Result.
func Run(t *testing.T, cases []Case, exec func(c Case) (uint64, error)) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			if c.Mem != nil {
				c.Mem = append([]byte(nil), c.Mem...)
			}
			got, err := exec(c)
			if c.Error != "" {
				if err == nil {
					t.Fatalf("expected an error (%q), got result %#x", c.Error, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if c.HasResult && got != c.Result {
				t.Errorf("result = %#x, want %#x", got, c.Result)
			}
		})
	}
}
