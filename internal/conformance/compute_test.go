package conformance

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
)

const computeDir = "../../ebpf/testdata/compute"

func TestLoadCompute(t *testing.T) {
	cases, err := LoadCompute(computeDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range cases {
		for pc, ins := range c.Program {
			if ins.Op&^ebpf.Opcode(ebpf.SourceX) == ebpf.OpCall && ins.Src == ebpf.CallHelper {
				t.Errorf("%s.%s: helper call at insn %d", c.Name, c.CPU, pc)
			}
		}
		if len(c.Program) == 0 {
			t.Errorf("%s.%s: empty program", c.Name, c.CPU)
		}
		if len(c.Inputs) < 10 {
			t.Errorf("%s.%s: only %d inputs", c.Name, c.CPU, len(c.Inputs))
		}
		switch c.CPU {
		case "v1", "v2", "v3", "v4":
		default:
			t.Errorf("%s: unexpected cpu %q", c.Name, c.CPU)
		}
	}
	t.Logf("%d compute cases", len(cases))
}

func TestLoadGolden(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	in, err := loadGolden(write("g", "# c\n- 0x0000000000000001\n0102 0x00000000000000ff 0201\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(in) != 2 || len(in[0].Mem) != 0 || in[0].Result != 1 || in[0].HasMemAfter {
		t.Errorf("first = %+v", in[0])
	}
	if in[1].Mem[0] != 1 || in[1].Result != 0xff || !in[1].HasMemAfter || in[1].MemAfter[0] != 2 {
		t.Errorf("second = %+v", in[1])
	}
	for _, bad := range []string{"", "01\n", "zz 0x1\n", "01 0xzz\n", "01 0x1 zz\n", "1 2 3 4\n"} {
		if _, err := loadGolden(write("bad", bad)); err == nil {
			t.Errorf("%q: expected an error", bad)
		}
	}
}

func TestComputeGoldenSanity(t *testing.T) {
	cases, err := LoadCompute(computeDir)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, c := range cases {
		counts[c.Name]++
		for _, in := range c.Inputs {
			// The classic CRC-32 check value.
			if c.Name == "crc32" && string(in.Mem) == "123456789" && in.Result != 0xcbf43926 {
				t.Errorf("crc32 check value = %#x", in.Result)
			}
			if (c.Name == "isort") != in.HasMemAfter {
				t.Errorf("%s: HasMemAfter = %v", c.Name, in.HasMemAfter)
			}
		}
	}
	for name, n := range counts {
		if n != 4 {
			t.Errorf("%s: %d cpu versions, want 4", name, n)
		}
	}
	if len(counts) != 6 {
		t.Errorf("%d programs, want 6", len(counts))
	}
}
