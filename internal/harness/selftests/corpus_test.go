package selftests

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tehmaze/bpf/internal/harness/kernelbtf"
)

// TestCorpus evaluates the whole kernel selftest corpus. Disagreements with
// the kernel are data, not failures; the test fails only for a panic, for
// an internal error of the interpreter, and when a count drops to zero.
func TestCorpus(t *testing.T) {
	dir := os.Getenv("BPF_SELFTESTS_DIR")
	if dir == "" {
		t.Skip("BPF_SELFTESTS_DIR is not set; build the corpus with internal/harness/selftests/build.sh")
	}
	start := time.Now()
	corpus, err := Load(dir, corpusOptions(t)...)
	if err != nil {
		t.Fatal(err)
	}

	var out *bufio.Writer
	if path := os.Getenv("SELFTESTS_RESULTS"); path != "" {
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := f.Close(); err != nil {
				t.Error(err)
			}
		}()
		out = bufio.NewWriter(f)
		defer func() {
			if err := out.Flush(); err != nil {
				t.Error(err)
			}
		}()
	}

	results := make([]Result, 0, len(corpus.Cases))
	for _, c := range corpus.Cases {
		r := Evaluate(c)
		results = append(results, r)
		if r.Verify == "panic" || r.Retval == RetvalInternal {
			t.Errorf("%s: internal failure: verify=%s %s retval=%s %s %s",
				c.Name(), r.Verify, r.VerifyErr, r.Retval, r.RetvalErr, r.RetvalDetail)
		}
		if out != nil {
			b, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := out.Write(append(b, '\n')); err != nil {
				t.Fatal(err)
			}
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "objects %d, programs %d, cases %d, skips %d", corpus.Objects, corpus.Programs, len(corpus.Cases), len(corpus.Skips))
	for _, k := range sortedCounts(corpus.SkipCounts()) {
		fmt.Fprintf(&b, ", %s=%d", k, corpus.SkipCounts()[k])
	}
	b.WriteString("\n\n")
	sum := Summarize(results)
	if err := sum.Write(&b); err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(&b, "\nelapsed %s\n", time.Since(start).Round(time.Millisecond))
	t.Log("\n" + b.String())

	if corpus.Objects == 0 || len(corpus.Cases) == 0 {
		t.Fatal("no objects or no cases")
	}
	for _, k := range []string{AgreeAccept, AgreeReject} {
		if sum.Verify[k] == 0 {
			t.Errorf("no %s results; the comparison is broken", k)
		}
	}
	if sum.Retval[RetvalMatch] == 0 {
		t.Error("no retval matches; the interpreter run is broken")
	}
}

// corpusKernel is the kernel series whose BTF the CO-RE programs of the
// corpus are relocated against: the release that the corpus is built from.
const corpusKernel = "7.3"

// corpusOptions loads what testelf cannot with ebpf/object, against the
// cached BTF of corpusKernel when there is one (the CO-RE programs are
// skipped without it).
func corpusOptions(t *testing.T) []Option {
	spec, err := kernelbtf.Cached(corpusKernel)
	if err != nil {
		t.Logf("CO-RE programs stay skipped: %v (bpf-loadcheck or BPF_FETCH_KERNELS=1 go test ./ebpf/btf caches it)", err)
		return []Option{WithObject()}
	}
	return []Option{WithTargetBTF(spec)}
}
