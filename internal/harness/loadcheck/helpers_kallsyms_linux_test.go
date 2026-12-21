package loadcheck

import (
	"bufio"
	"encoding/binary"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
)

// kallsymsTable reads the addresses of names from /proc/kallsyms. It skips
// the test when the kernel hides them.
func kallsymsTable(t *testing.T, names ...string) map[string]uint64 {
	t.Helper()
	f, err := os.Open("/proc/kallsyms")
	if err != nil {
		t.Skip(err)
	}
	defer func() { _ = f.Close() }()
	table := map[string]uint64{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 {
			continue
		}
		for _, name := range names {
			if fields[2] != name {
				continue
			}
			addr, err := strconv.ParseUint(fields[0], 16, 64)
			if err != nil {
				t.Fatal(err)
			}
			if addr == 0 {
				t.Skip("/proc/kallsyms hides the addresses")
			}
			table[name] = addr
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if len(table) != len(names) {
		t.Skipf("/proc/kallsyms has %d of the symbols %q", len(table), names)
	}
	return table
}

// TestOracleKallsymsLookupName compares bpf_kallsyms_lookup_name with the
// kernel: the result and the 8 bytes it stores, which hold a marker before.
func TestOracleKallsymsLookupName(t *testing.T) {
	needTaskTrace(t, bpf.KernelVersion{Major: 5, Minor: 16}, "bpf_kallsyms_lookup_name")
	table := kallsymsTable(t, "bpf_prog_put", "vfs_read")
	for _, tc := range []struct {
		label string
		name  string
		size  int32
		flags int32
	}{
		{"function", "vfs_read\x00", 9, 0},
		{"another function", "bpf_prog_put\x00", 13, 0},
		{"bytes after the NUL", "vfs_read\x00xyz\x00", 13, 0},
		{"unknown", "no_such_symbol\x00", 15, 0},
		{"empty name", "\x00\x00", 2, 0},
		{"no NUL", "vfs_read", 8, 0},
		{"size 1", "\x00", 1, 0},
		{"size 0", "", 0, 0},
		{"flags", "vfs_read\x00", 9, 1},
		{"flags and unknown", "no_such_symbol\x00", 15, 1},
		{"high flag bit", "vfs_read\x00", 9, -1 << 31},
	} {
		t.Run(tc.label, func(t *testing.T) {
			var buf [16]byte
			copy(buf[:], tc.name)
			for _, sel := range []struct {
				name  string
				word  int
				shift int32
			}{{"result", -1, 0}, {"low half", 0, 0}, {"high half", 0, 32}} {
				var a ebpf.Assembler
				a.Emit(
					ebpf.LdImm64(ebpf.R1, binary.LittleEndian.Uint64(buf[0:])),
					ebpf.StxDW(ebpf.R10, ebpf.R1, -16),
					ebpf.LdImm64(ebpf.R1, binary.LittleEndian.Uint64(buf[8:])),
					ebpf.StxDW(ebpf.R10, ebpf.R1, -8),
					ebpf.LdImm64(ebpf.R1, 0x5a5a5a5a5a5a5a5a),
					ebpf.StxDW(ebpf.R10, ebpf.R1, -24),
					ebpf.Mov64Reg(ebpf.R1, ebpf.R10),
					ebpf.Add64Imm(ebpf.R1, -16),
					ebpf.Mov64Imm(ebpf.R2, tc.size),
					ebpf.Mov64Imm(ebpf.R3, tc.flags),
					ebpf.Mov64Reg(ebpf.R4, ebpf.R10),
					ebpf.Add64Imm(ebpf.R4, -24),
					ebpf.CallImm(ebpf.HelperKallsymsLookupName),
					ebpf.Mov64Reg(ebpf.R7, ebpf.R0),
				)
				ttPick(&a, sel.word, -24, sel.shift)
				insns, err := a.Assemble()
				if err != nil {
					t.Fatal(err)
				}
				kernel := ttRunKernel(t, ttLoad(t, insns, 0))
				vm, err := ebpf.New(insns, ebpf.WithKsyms(table))
				if err != nil {
					t.Fatal(err)
				}
				ours, err := vm.RunRaw(nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				if uint32(ours) != kernel {
					t.Errorf("%s: kernel %#x, interpreter %#x", sel.name, kernel, uint32(ours))
				}
			}
		})
	}
}
