package seccomp

import (
	"testing"
)

// TestLibseccompFixtureCoverage checks that every exported libseccomp
// program is a valid seccomp filter and that its golden file has enough
// cases for TestLibseccompBinOnVM to mean something.
func TestLibseccompFixtureCoverage(t *testing.T) {
	for _, name := range fixtureNames(t) {
		t.Run(name, func(t *testing.T) {
			if err := ValidateFilter(loadBin(t, name)); err != nil {
				t.Fatalf("ValidateFilter: %v", err)
			}
			if n := len(loadGolden(t, name)); n < 200 {
				t.Errorf("only %d cases, want at least 200", n)
			}
		})
	}
}
