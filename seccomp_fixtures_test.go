package bpf

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// seccompWant converts the action text printed by libseccomp's scmp_bpf_sim
// to the value the program must return. The simulator prints TRAP without its
// data, so mask reports which bits to compare.
func seccompWant(t *testing.T, s string) (want, mask uint32) {
	t.Helper()
	full := uint32(0xffffffff)
	name, arg, hasArg := strings.Cut(s, "(")
	var data uint64
	if hasArg {
		var err error
		data, err = strconv.ParseUint(strings.TrimSuffix(arg, ")"), 10, 16)
		if err != nil {
			t.Fatalf("bad action %q: %v", s, err)
		}
	}
	switch name {
	case "ALLOW":
		return SeccompRetAllow, full
	case "ERRNO":
		return SeccompRetErrno | uint32(data), full
	case "KILL_PROCESS":
		return SeccompRetKillProcess, full
	case "KILL", "KILL_THREAD":
		return SeccompRetKillThread, full
	case "TRAP":
		return SeccompRetTrap, SeccompRetActionFull
	case "TRACE":
		return SeccompRetTrace | uint32(data), full
	case "LOG":
		return SeccompRetLog, full
	}
	t.Fatalf("unknown action %q", s)
	return 0, 0
}

// TestSeccompFixtures is the libseccomp oracle: programs exported by
// seccomp_export_bpf are run on inputs whose verdicts were produced by
// libseccomp's own scmp_bpf_sim (see testdata/seccomp/gen.sh).
func TestSeccompFixtures(t *testing.T) {
	bins, _ := filepath.Glob(filepath.Join("testdata", "seccomp", "*.bin"))
	if len(bins) == 0 {
		t.Fatal("no testdata/seccomp/*.bin fixtures")
	}
	order := binary.LittleEndian
	for _, bin := range bins {
		name := strings.TrimSuffix(filepath.Base(bin), ".bin")
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(bin)
			if err != nil {
				t.Fatal(err)
			}
			if len(raw)%8 != 0 {
				t.Fatalf("%d bytes is not a multiple of 8", len(raw))
			}
			prog, err := Decode(raw, order)
			if err != nil {
				t.Fatal(err)
			}
			if err := ValidateSeccomp(prog); err != nil {
				t.Fatalf("ValidateSeccomp: %v", err)
			}
			vm, err := NewRaw(prog, WithSeccomp(order))
			if err != nil {
				t.Fatal(err)
			}
			text, err := os.ReadFile(strings.TrimSuffix(bin, ".bin") + ".golden")
			if err != nil {
				t.Fatal(err)
			}
			n := 0
			for i, line := range strings.Split(strings.TrimSpace(string(text)), "\n") {
				f := strings.Fields(line)
				if len(f) != 10 {
					t.Fatalf("golden line %d: want 10 fields, got %d", i+1, len(f))
				}
				var v [9]uint64
				for j := range v {
					if j == 1 { // nr is signed in struct seccomp_data
						nr, err := strconv.ParseInt(f[j], 0, 32)
						if err != nil {
							t.Fatalf("golden line %d nr: %v", i+1, err)
						}
						v[j] = uint64(nr)
						continue
					}
					if v[j], err = strconv.ParseUint(f[j], 0, 64); err != nil {
						t.Fatalf("golden line %d field %d: %v", i+1, j+1, err)
					}
				}
				d := SeccompData{NR: int32(v[1]), Arch: uint32(v[0]), InstructionPointer: v[2]}
				copy(d.Args[:], v[3:])
				want, mask := seccompWant(t, f[9])
				got, err := vm.RunSeccomp(&d)
				if err != nil {
					t.Fatalf("line %d: %v", i+1, err)
				}
				if got&mask != want&mask {
					t.Errorf("line %d (%s): got %#x, simulator says %s (%#x)", i+1, strings.Join(f[:9], " "), got, f[9], want)
				}
				n++
			}
			if n < 200 {
				t.Errorf("only %d cases, want at least 200", n)
			}
			t.Log(fmt.Sprintf("%d cases", n))
		})
	}
}
