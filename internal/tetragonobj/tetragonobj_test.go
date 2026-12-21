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
