package conformance

import (
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
)

const dataDir = "../../ebpf/testdata/conformance"

func TestLoadVendored(t *testing.T) {
	cases, err := Load(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) != 313 {
		t.Errorf("loaded %d cases, want 313", len(cases))
	}
	seen := map[string]bool{}
	withMem, withRaw, helpers := 0, 0, 0
	for _, c := range cases {
		if seen[c.Name] {
			t.Errorf("duplicate case %s", c.Name)
		}
		seen[c.Name] = true
		if len(c.Program) == 0 {
			t.Errorf("%s: empty program", c.Name)
		}
		if !c.HasResult {
			t.Errorf("%s: no result", c.Name)
		}
		if c.Mem != nil {
			withMem++
		}
		if c.Raw != nil {
			withRaw++
		}
		if c.HelperCalls {
			helpers++
		}
	}
	t.Logf("%d cases: %d with mem, %d with raw, %d with helper calls", len(cases), withMem, withRaw, helpers)
}

// TestRawAgreesWithAsm checks that for every file with both sections the
// assembled program encodes to the raw bytes.
func TestRawAgreesWithAsm(t *testing.T) {
	cases, err := Load(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	agree := 0
	for _, c := range cases {
		if c.Raw == nil || c.AsmProgram == nil {
			continue
		}
		got, err := ebpf.Encode(c.AsmProgram, binary.LittleEndian)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, c.Raw) {
			t.Errorf("%s: assembled %x != raw %x", c.Name, got, c.Raw)
			continue
		}
		agree++
	}
	t.Logf("asm and raw agree in %d file(s)", agree)
	if agree == 0 {
		t.Error("no file has both asm and raw")
	}
}

// TestRoundTrip checks that every vendored program survives Encode, Decode.
func TestRoundTrip(t *testing.T) {
	cases, err := Load(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		b, err := ebpf.Encode(c.Program, binary.LittleEndian)
		if err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		back, err := ebpf.Decode(b, binary.LittleEndian)
		if err != nil || !slices.Equal(back, c.Program) {
			t.Errorf("%s: encode/decode round trip differs (%v)", c.Name, err)
		}
	}
}

func TestParse(t *testing.T) {
	c, err := Parse("x", `# comment
-- asm
mov %r0, 0x10 # trailing
ldxb %r1, [%r2+1]
exit
-- mem
aa bb
cc
-- result
0x1122334455667788
-- no register offset
call instruction
-- c
#include <stdint.h>
int main(void) { return 0; }
`)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.Mem, []byte{0xaa, 0xbb, 0xcc}) {
		t.Errorf("mem = %x", c.Mem)
	}
	if c.Result != 0x1122334455667788 || !c.HasResult {
		t.Errorf("result = %#x", c.Result)
	}
	if len(c.Program) != 3 || !c.NoRegisterOffset || c.HelperCalls {
		t.Errorf("program %d, noRegOff %v, helpers %v", len(c.Program), c.NoRegisterOffset, c.HelperCalls)
	}
}

func TestParseRawWinsAndDecimalResult(t *testing.T) {
	c, err := Parse("x", "-- asm\nmov %r0, 1\nexit\n-- raw\n0x00000000000000b7\n0x0000000000000095\n-- result\n-1\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.Result != ^uint64(0) {
		t.Errorf("result = %#x", c.Result)
	}
	if c.Program[0].Imm != 0 {
		t.Errorf("raw section did not take precedence: %v", c.Program[0])
	}
	if c.AsmProgram[0].Imm != 1 {
		t.Errorf("asm program missing")
	}
	if !c.HasResult {
		t.Error("HasResult not set")
	}
}

func TestParseErrors(t *testing.T) {
	tests := map[string]string{
		"no result":   "-- asm\nexit\n",
		"no program":  "-- result\n0x1\n",
		"bad section": "-- bogus\n-- result\n1\n",
		"bad asm":     "-- asm\nnope\n-- result\n1\n",
		"bad mem":     "-- asm\nexit\n-- mem\nzz\n-- result\n1\n",
		"bad raw":     "-- raw\nxyz\n-- result\n1\n",
		"bad result":  "-- asm\nexit\n-- result\nfoo\n",
	}
	for name, src := range tests {
		if _, err := Parse(name, src); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestParseErrorSection(t *testing.T) {
	c, err := Parse("x", "-- asm\nor %r0, %r10\nexit\n-- error\nInvalid\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.Error != "Invalid" || c.HasResult {
		t.Errorf("error %q hasResult %v", c.Error, c.HasResult)
	}
}

func TestRun(t *testing.T) {
	cases := []Case{
		{Name: "ok", Result: 7, HasResult: true, Mem: []byte{1, 2}},
		{Name: "expects error", Error: "Invalid"},
	}
	var sawMem []byte
	Run(t, cases, func(c Case) (uint64, error) {
		if c.Error != "" {
			return 0, errors.New("anything at all")
		}
		sawMem = c.Mem
		c.Mem[0] = 99 // must not leak into the case
		return 7, nil
	})
	if len(sawMem) != 2 || cases[0].Mem[0] != 1 {
		t.Errorf("Run did not isolate Mem: case mem %v", cases[0].Mem)
	}
}

func TestLoadMissingDir(t *testing.T) {
	if _, err := Load(t.TempDir()); err == nil || !strings.Contains(err.Error(), "no .data files") {
		t.Errorf("err = %v", err)
	}
}
