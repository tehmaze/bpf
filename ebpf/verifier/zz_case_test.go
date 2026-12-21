package verifier_test

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/verifier"
)

func TestZZCase(t *testing.T) {
	name := os.Getenv("ZZ_CASE")
	if name == "" {
		t.Skip()
	}
	kv := os.Getenv("ZZ_KERNEL")
	if kv == "" {
		kv = "7.3"
	}
	var maj, min uint16
	fmt.Sscanf(kv, "%d.%d", &maj, &min)
	st, err := selftestPrograms(os.Getenv("BPF_SELFTESTS_DIR"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range st {
		if !strings.Contains(p.Case, name) {
			continue
		}
		var buf bytes.Buffer
		_, err := verifier.Verify(p.Prog, verifier.WithKernel(bpf.KernelVersion{Major: maj, Minor: min}), verifier.WithLog(&buf), verifier.ScanAny())
		lines := strings.Split(buf.String(), "\n")
		if len(lines) > 60 {
			lines = lines[len(lines)-60:]
		}
		fmt.Printf("=== %s: err=%v\n", p.Case, err)
		if os.Getenv("ZZ_LOG") != "" {
			fmt.Println(strings.Join(lines, "\n"))
		}
	}
}
