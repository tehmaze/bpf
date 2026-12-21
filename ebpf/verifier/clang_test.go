package verifier

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestClangFixtures runs the walk over every little-endian clang fixture of
// package ebpf and logs the verdicts. The kernel's verdicts are in the oracle
// table, so nothing here asserts on them: the test only checks that the walk
// ends, and that it fails with an *Error or ErrNotImplemented.
func TestClangFixtures(t *testing.T) {
	bins, err := filepath.Glob("../testdata/clang/*.bpfel.*.bin")
	if err != nil || len(bins) == 0 {
		t.Fatalf("no fixtures: %v", err)
	}
	reasons := map[string]int{}
	var accepted, rejected, notImpl int
	for _, bin := range bins {
		raw, err := os.ReadFile(bin)
		if err != nil {
			t.Fatal(err)
		}
		insns, err := ebpf.Decode(raw, binary.LittleEndian)
		if err != nil {
			t.Fatalf("%s: %v", bin, err)
		}
		_, err = Verify(&Program{Instructions: insns, Type: progs.TypeSocketFilter, GPL: true})
		var e *Error
		switch {
		case err == nil:
			accepted++
		case errors.Is(err, ErrNotImplemented):
			notImpl++
			reasons["not implemented: "+err.Error()]++
		case errors.As(err, &e):
			rejected++
			reasons[e.Kind.String()+": "+strings.Fields(e.Msg + " ")[0]+" ..."]++
			t.Logf("%s: %v", filepath.Base(bin), err)
		default:
			t.Errorf("%s: unexpected error %T: %v", bin, err, err)
		}
	}
	t.Logf("%d fixtures: %d accepted, %d rejected, %d not implemented", len(bins), accepted, rejected, notImpl)
	keys := make([]string, 0, len(reasons))
	for k := range reasons {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		t.Logf("%4d  %s", reasons[k], k)
	}
}
