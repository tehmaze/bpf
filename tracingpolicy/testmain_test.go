package tracingpolicy

import (
	"testing"

	"github.com/tehmaze/bpf/internal/testenv"
)

// TestMain skips the tests in a module download, which has no test data.
func TestMain(m *testing.M) {
	testenv.Main(m)
}
