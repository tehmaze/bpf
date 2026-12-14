package ebpf

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var (
	objdumpLine  = regexp.MustCompile(`^\s*(\d+):\t(.*)$`)
	labelSuffix  = regexp.MustCompile(`\s*<[^<>]*>$`)
	runOfSpace   = regexp.MustCompile(`\s+`)
	fixtureOrder = map[string]binary.ByteOrder{"bpfel": binary.LittleEndian, "bpfeb": binary.BigEndian}
)

type listing struct {
	slots []int    // raw slot index of each instruction
	text  []string // normalized mnemonic text
}

func readObjdump(t *testing.T, path string) listing {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var l listing
	for _, line := range strings.Split(string(raw), "\n") {
		m := objdumpLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		slot, err := strconv.Atoi(m[1])
		if err != nil {
			t.Fatal(err)
		}
		txt := labelSuffix.ReplaceAllString(m[2], "")
		txt = strings.TrimSpace(runOfSpace.ReplaceAllString(txt, " "))
		l.slots = append(l.slots, slot)
		l.text = append(l.text, txt)
	}
	return l
}

// TestClangFixtures checks Decode, String and Encode against the committed
// clang and llvm-objdump output.
func TestClangFixtures(t *testing.T) {
	bins, err := filepath.Glob("testdata/clang/*.bin")
	if err != nil {
		t.Fatal(err)
	}
	if len(bins) < 50 {
		t.Fatalf("only %d fixtures found; run testdata/clang/gen.sh", len(bins))
	}
	for _, bin := range bins {
		name := strings.TrimSuffix(filepath.Base(bin), ".bin")
		t.Run(name, func(t *testing.T) {
			parts := strings.Split(name, ".")
			if len(parts) < 4 {
				t.Fatalf("unexpected fixture name %q", name)
			}
			order, ok := fixtureOrder[parts[1]]
			if !ok {
				t.Fatalf("unknown target %q", parts[1])
			}
			data, err := os.ReadFile(bin)
			if err != nil {
				t.Fatal(err)
			}
			want := readObjdump(t, strings.TrimSuffix(bin, ".bin")+".objdump")

			prog, err := Decode(data, order)
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			if len(prog) != len(want.text) {
				t.Fatalf("decoded %d instructions, objdump lists %d", len(prog), len(want.text))
			}
			slot := 0
			for n, ins := range prog {
				// objdump numbers slots continuously across a file's
				// functions, so compare only distances within the listing.
				if d := want.slots[n] - want.slots[0]; d != slot {
					t.Fatalf("insn %d: slot %d, objdump says %d", n, slot, d)
				}
				if got := ins.String(); got != want.text[n] {
					t.Errorf("insn %d (slot %d): String() = %q, objdump = %q", n, slot, got, want.text[n])
				}
				slot += ins.Slots()
			}
			if slot*SlotSize != len(data) {
				t.Errorf("slot count %d does not cover %d bytes", slot, len(data))
			}

			enc, err := Encode(prog, order)
			if err != nil {
				t.Fatalf("Encode: %v", err)
			}
			if !bytes.Equal(enc, data) {
				t.Error("Encode does not reproduce the section bytes")
			}
		})
	}
}
