package verifier_test

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/verifier"
)

func TestZZTime(t *testing.T) {
	name := os.Getenv("ZZ_TIME")
	if name == "" {
		t.Skip()
	}
	st, err := selftestPrograms(os.Getenv("BPF_SELFTESTS_DIR"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range st {
		if !strings.Contains(p.Case, name) {
			continue
		}
		start := time.Now()
		res, err := verifier.Verify(p.Prog, verifier.WithKernel(bpf.KernelVersion{Major: 7, Minor: 3}))
		fmt.Printf("%s: %v err=%v res=%+v\n", p.Case, time.Since(start), err, res)
	}
}
