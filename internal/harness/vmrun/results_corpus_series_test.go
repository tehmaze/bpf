package vmrun

import (
	"os"
	"regexp"
	"testing"
)

// TestCorpusSeriesMatchesBuild keeps corpusSeries in step with the release
// internal/harness/selftests/build.sh compiles the corpus from.
func TestCorpusSeriesMatchesBuild(t *testing.T) {
	b, err := os.ReadFile("../selftests/build.sh")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^LINUX_TAG=v(\S+)$`).FindSubmatch(b)
	if m == nil {
		t.Fatal("no LINUX_TAG in build.sh")
	}
	if got := string(m[1]); got != corpusSeries {
		t.Errorf("build.sh builds the corpus from v%s, corpusSeries is %q", got, corpusSeries)
	}
}
