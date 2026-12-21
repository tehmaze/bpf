package verifier_test

import (
	"fmt"
	"os"
	"sort"
	"testing"
	"time"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/verifier"
)

func TestZZSlow(t *testing.T) {
	if os.Getenv("ZZ_SLOW") == "" {
		t.Skip()
	}
	st, err := selftestPrograms(os.Getenv("BPF_SELFTESTS_DIR"))
	if err != nil {
		t.Fatal(err)
	}
	type row struct {
		c string
		d time.Duration
		e string
	}
	var rows []row
	var total time.Duration
	for _, p := range st {
		for _, v := range [][2]uint16{{4, 19}, {5, 4}, {5, 10}, {5, 15}, {6, 1}, {6, 6}, {6, 12}, {6, 18}, {6, 19}, {7, 0}, {7, 1}, {7, 2}, {7, 3}} {
			s := time.Now()
			_, err := verifier.Verify(p.Prog, verifier.WithKernel(bpf.KernelVersion{Major: v[0], Minor: v[1]}))
			d := time.Since(s)
			total += d
			e := ""
			if err != nil {
				e = err.Error()
				if len(e) > 60 {
					e = e[:60]
				}
			}
			rows = append(rows, row{fmt.Sprintf("%s@%d.%d", p.Case, v[0], v[1]), d, e})
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].d > rows[j].d })
	fmt.Println("total", total)
	for _, r := range rows[:40] {
		fmt.Printf("%8v %s  %s\n", r.d.Round(time.Millisecond), r.c, r.e)
	}
}
