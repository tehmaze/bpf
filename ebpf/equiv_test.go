package ebpf

import (
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
)

// equivVersions are the targets of the equivalence golden: the zero version,
// versions below the floor, every release of the tables, and versions above.
func equivVersions() []bpf.KernelVersion {
	vs := []bpf.KernelVersion{{}, {Major: 2, Minor: 6}, {Major: 3, Minor: 10}, {Major: 4, Minor: 0}, {Major: 4, Minor: 18}}
	vs = append(vs, releases...)
	return append(vs, bpf.KernelVersion{Major: 7, Minor: 4}, bpf.KernelVersion{Major: 9, Minor: 0})
}

func equivDump() string {
	var b strings.Builder
	cases := gateCases()
	for _, v := range equivVersions() {
		for i, c := range cases {
			opts := append([]Option{}, c.opts...)
			opts = append(opts, WithKernel(v))
			res := "ok"
			if err := Verify(c.insns, opts...); err != nil {
				res = err.Error()
			}
			fmt.Fprintf(&b, "feature v=%v case=%d %s\n", v, i, res)
		}
		h := sha256.New()
		bad := 0
		for id := int32(-2); id <= 400; id++ {
			set := NewHelperSet()
			set.Register(id, func(*Call) (uint64, error) { return 0, nil })
			res := "ok"
			if err := Verify(prog(movK(R0, 0), callH(id), exit()), WithHelpers(set), WithKernel(v)); err != nil {
				res = err.Error()
				bad++
			}
			fmt.Fprintf(h, "%d %s\n", id, res)
		}
		fmt.Fprintf(&b, "helpers v=%v rejected=%d sha256=%x\n", v, bad, h.Sum(nil))
	}
	for id := int32(-2); id <= 400; id++ {
		name, ok1 := HelperName(id)
		since, ok2 := HelperSince(id)
		fmt.Fprintf(&b, "helper %d %q %v %v %v\n", id, name, ok1, since, ok2)
	}
	return b.String()
}

// TestEquivalenceWithOldTables compares the answers of the package with those
// recorded from the tables that preceded internal/since. EQUIV_WRITE=1
// records them.
func TestEquivalenceWithOldTables(t *testing.T) {
	const path = "testdata/equiv/ebpf.golden"
	got := equivDump()
	if os.Getenv("EQUIV_WRITE") != "" {
		if err := os.MkdirAll("testdata/equiv", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		gl, wl := strings.Split(got, "\n"), strings.Split(string(want), "\n")
		for i := range min(len(gl), len(wl)) {
			if gl[i] != wl[i] {
				t.Fatalf("line %d differs:\n got %s\nwant %s", i+1, gl[i], wl[i])
			}
		}
		t.Fatalf("length differs: %d lines, want %d", len(gl), len(wl))
	}
}
