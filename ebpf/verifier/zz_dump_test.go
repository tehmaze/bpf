package verifier_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestZZDump(t *testing.T) {
	out := os.Getenv("ZZ_OUT")
	if out == "" {
		t.Skip()
	}
	ks, rows, err := readVerdicts(filepath.Join("testdata", "oracle", "verdicts.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	byCase := map[[2]string][]verdict{}
	for _, r := range rows {
		byCase[[2]string{r.Suite, r.Case}] = r.Cells
	}
	st, err := selftestPrograms(os.Getenv("BPF_SELFTESTS_DIR"))
	if err != nil {
		t.Fatal(err)
	}
	known := st[:0]
	for _, p := range st {
		if _, ok := byCase[[2]string{p.Suite, p.Case}]; ok {
			known = append(known, p)
		}
	}
	cells := runAll(ks, byCase, known)
	var b strings.Builder
	for _, c := range cells {
		if c.Cat.isAgree() {
			continue
		}
		fmt.Fprintf(&b, "%s\t%s\t%s\t%s\t%s\n", c.Case, c.Kernel, c.Cat, strings.ReplaceAll(c.Msg, "\n", " "), "")
	}
	os.WriteFile(out, []byte(b.String()), 0o644)
}
