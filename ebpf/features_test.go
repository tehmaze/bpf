package ebpf

import (
	"bytes"
	"crypto/sha256"
	"flag"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
)

var updateGolden = flag.Bool("update-withkernel", false, "rewrite testdata/kernel/withkernel.golden")

// oracleTargets are the kernels the equivalence oracle runs: every tag of the
// tables, three releases older than the floor (the error text prints the
// target as given), and one newer than the tables.
func oracleTargets() []bpf.KernelVersion {
	vs := []bpf.KernelVersion{{Major: 3, Minor: 10}, {Major: 4, Minor: 4}, {Major: 4, Minor: 18}}
	vs = append(vs, releases...)
	return append(vs, bpf.KernelVersion{Major: 7, Minor: 9}, bpf.KernelVersion{Major: 9})
}

// oracleHelpers registers helper IDs -2 to 400, so that the helper gate and
// not the helper set decides.
func oracleHelpers() *HelperSet {
	set := NewHelperSet()
	for id := int32(-2); id <= 400; id++ {
		set.Register(id, func(*Call) (uint64, error) { return 0, nil })
	}
	return set
}

// oracleTranscript verifies every instruction feature and every helper ID
// with the option that opt gives for target v, and returns one line per
// program with the error text.
func oracleTranscript(v bpf.KernelVersion, opt func(bpf.KernelVersion) Option) string {
	var b strings.Builder
	line := func(name string, insns []Instruction, opts ...Option) {
		err := Verify(insns, append(opts, opt(v))...)
		_, nerr := New(insns, append(opts, opt(v))...)
		if (err == nil) != (nerr == nil) || (err != nil && err.Error() != nerr.Error()) {
			fmt.Fprintf(&b, "%s: Verify and New differ: %v / %v\n", name, err, nerr)
			return
		}
		if err == nil {
			fmt.Fprintf(&b, "%s: ok\n", name)
			return
		}
		fmt.Fprintf(&b, "%s: %v\n", name, err)
	}
	for _, c := range gateCases() {
		line(featureTable[c.feat].name, c.insns, append(c.opts, WithHelpers(oracleHelpers()))...)
	}
	line("atomic_store_release", prog(movK(R0, 0), AtomicStoreRel8(R10, R1, -1), exit()))
	set := oracleHelpers()
	for id := int32(-2); id <= 400; id++ {
		line(fmt.Sprintf("helper %d", id), prog(movK(R0, 0), callH(id), exit()), WithHelpers(set))
	}
	return b.String()
}

// goldenFull lists the targets whose whole transcript is kept in the golden
// file, for a readable diff; the others are kept as hashes.
var goldenFull = map[string]bool{"3.10": true, "5.4": true, "6.1": true}

func TestWithKernelGolden(t *testing.T) {
	var out bytes.Buffer
	for _, v := range oracleTargets() {
		tr := oracleTranscript(v, WithKernel)
		fmt.Fprintf(&out, "== %v %x\n", v, sha256.Sum256([]byte(tr)))
		if goldenFull[v.String()] {
			out.WriteString(tr)
		}
	}
	const path = "testdata/kernel/withkernel.golden"
	if *updateGolden {
		if err := os.WriteFile(path, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(want, out.Bytes()) {
		wl, gl := strings.Split(string(want), "\n"), strings.Split(out.String(), "\n")
		for i := 0; i < len(wl) && i < len(gl); i++ {
			if wl[i] != gl[i] {
				t.Fatalf("golden line %d:\n got %s\nwant %s", i+1, gl[i], wl[i])
			}
		}
		t.Fatalf("golden length: got %d lines, want %d", len(gl), len(wl))
	}
}
