package corpus_test

import (
	"fmt"
	"os"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/internal/harness/selftests"
	"github.com/tehmaze/bpf/support/kernel"
)

// TestFeaturesCorpus is oracle 2 on the kernel selftest corpus: for every
// program, Verify with WithKernel(v) and with WithFeatures(Mainline(v))
// return the same error, for a spread of releases. It runs when
// BPF_SELFTESTS_DIR names the built corpus; no kernel is involved.
func TestFeaturesCorpus(t *testing.T) {
	dir := os.Getenv("BPF_SELFTESTS_DIR")
	if dir == "" {
		t.Skip("BPF_SELFTESTS_DIR is not set; build the corpus with internal/harness/selftests/build.sh")
	}
	corpus, err := selftests.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(corpus.Cases) == 0 {
		t.Fatal("no cases")
	}
	targets := []bpf.KernelVersion{{Major: 4, Minor: 19}, {Major: 5, Minor: 4}, {Major: 5, Minor: 15}, {Major: 6, Minor: 1}, {Major: 6, Minor: 12}, {Major: 7, Minor: 3}, {}}
	var rejected int
	for _, c := range corpus.Cases {
		built, _ := selftests.BuildMaps(c.Maps)
		for _, v := range targets {
			a := ebpf.Validate(c.Insns, ebpf.WithMaps(built...), ebpf.WithKernel(v))
			b := ebpf.Validate(c.Insns, ebpf.WithMaps(built...), ebpf.WithFeatures(kernel.Mainline(v)))
			if fmt.Sprint(a) != fmt.Sprint(b) {
				t.Fatalf("%s %s at %v: WithKernel %v, WithFeatures %v", c.File, c.Func, v, a, b)
			}
			if a != nil {
				rejected++
			}
		}
	}
	t.Logf("%d cases, %d targets, %d rejections", len(corpus.Cases), len(targets), rejected)
}
