package tetragonobj

import (
	"strings"
	"testing"
)

func TestIndexIsPinned(t *testing.T) {
	if !strings.HasPrefix(Index, "sha256:") || len(Index) != len("sha256:")+64 {
		t.Errorf("Index %q is not a sha256 digest", Index)
	}
}

func TestKernelBTFPath(t *testing.T) {
	if p, ok := KernelBTFPath("0.1"); ok || p != "" {
		t.Errorf("KernelBTFPath(unknown series) = %q, %v", p, ok)
	}
	p, _ := KernelBTFPath("6.12")
	if p != "" && !strings.HasSuffix(p, "-amd64/vmlinux.btf") {
		t.Errorf("KernelBTFPath(6.12) = %q", p)
	}
}
