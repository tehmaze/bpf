package verifier_test

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
)

func TestZZTypeScan(t *testing.T) {
	dir := os.Getenv("BPF_SELFTESTS_DIR")
	if dir == "" {
		t.Skip()
	}
	oracle := filepath.Join("testdata", "oracle")
	ks, rows, _ := readVerdicts(filepath.Join(oracle, "verdicts.tsv"))
	byCase := map[[2]string][]verdict{}
	for _, r := range rows {
		byCase[[2]string{r.Suite, r.Case}] = r.Cells
	}
	st, err := selftestPrograms(dir)
	if err != nil {
		t.Fatal(err)
	}
	byType := map[progs.Type][]program{}
	for _, p := range st {
		if _, ok := byCase[[2]string{p.Suite, p.Case}]; ok && !verifier.Supported(p.Prog.Type) {
			byType[p.Prog.Type] = append(byType[p.Prog.Type], p)
		}
	}
	only := os.Getenv("SCAN_TYPES")
	var types []progs.Type
	for ty := range byType {
		types = append(types, ty)
	}
	sort.Slice(types, func(i, j int) bool { return len(byType[types[i]]) > len(byType[types[j]]) })
	for _, ty := range types {
		if only != "" && !strings.Contains(","+only+",", ","+ty.String()+",") {
			fmt.Printf("%-24s progs=%d\n", ty, len(byType[ty]))
			continue
		}
		verifier.ScanSetSupported(ty, true)
		cells := runAll(ks, byCase, byType[ty])
		verifier.ScanSetSupported(ty, false)
		cnt := map[category]int{}
		var bad []string
		nr := map[string]int{}
		for _, c := range cells {
			cnt[c.Cat]++
			if c.Cat == catNotJudged && os.Getenv("SCAN_N") != "" {
				nr[clipMsg(c.Msg)]++
			}
			if c.Cat == catUnsound || c.Cat == catOverStrict || c.Cat == catPanic {
				bad = append(bad, fmt.Sprintf("  %s %s %s: %s", c.Cat[:9], c.Kernel, c.Case, clipMsg(c.Msg)))
			}
		}
		fmt.Printf("%-24s progs=%d agree=%d kind=%d U=%d x=%d n=%d P=%d T=%d\n", ty, len(byType[ty]),
			cnt[catAgree], cnt[catAgreeKind], cnt[catUnsound], cnt[catOverStrict], cnt[catNotJudged], cnt[catPanic], cnt[catTimeout])
		for m, k := range nr {
			fmt.Printf("  n %4d %s\n", k, m)
		}
		if os.Getenv("SCAN_V") != "" {
			sort.Strings(bad)
			for _, b := range bad {
				fmt.Println(b)
			}
		}
	}
}
