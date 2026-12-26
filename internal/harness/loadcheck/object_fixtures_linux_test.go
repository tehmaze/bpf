//go:build linux

package loadcheck_test

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/tehmaze/bpf/ebpf/object"
	"github.com/tehmaze/bpf/internal/harness/loadcheck"
)

// suiteObjects is the suite of the records of TestObjectFixtures.
const suiteObjects = "objects"

// TestObjectFixtures loads every program of the little-endian objects in
// ebpf/testdata/netprog and ebpf/testdata/object into the running kernel, one
// by one with the maps of its object, and writes a record per program. The
// records make the table that the tests of cmd/bpf-verify compare the command
// with. To record it again, run from the root:
//
//	make -C internal/harness loadcheck-matrix \
//	    LOADCHECK_FLAGS='-test-binary build/loadcheck.test -init-binary build/bpf-loadcheck-init -out build/loadcheck \
//	        -data ebpf/testdata/netprog -data ebpf/testdata/object -env LOADCHECK_ROOT=/src' \
//	    LOADCHECK_ARGS='-test.v -test.run TestObjectFixtures'
//	BPF_VERIFY_RESULTS=$PWD/build/loadcheck go test -run TestUpdateVerdicts ./cmd/bpf-verify
//
// It runs only on a kernel that can be thrown away
// (LOADCHECK_DISPOSABLE_KERNEL=1, which bpf-loadcheck run sets), and skips when
// the guest was not given the objects.
func TestObjectFixtures(t *testing.T) {
	if os.Getenv("LOADCHECK_DISPOSABLE_KERNEL") != "1" {
		t.Skip("bulk loads can crash a kernel: set LOADCHECK_DISPOSABLE_KERNEL=1 to run them on a kernel you can lose (bpf-loadcheck run does)")
	}
	needEBPF(t)
	for _, dir := range []string{"netprog", "object"} {
		files, err := filepath.Glob(filepath.Join(repoPath("ebpf", "testdata", dir), "*.o"))
		if err != nil {
			t.Fatal(err)
		}
		if len(files) == 0 {
			t.Skipf("no objects of ebpf/testdata/%s here", dir)
		}
		for _, file := range files {
			if strings.HasSuffix(file, ".bpfeb.o") {
				continue // the pinned kernels are little-endian
			}
			c, err := object.LoadFile(file)
			if err != nil {
				t.Errorf("%s: %v", file, err)
				continue
			}
			for _, p := range c.Programs {
				rec := loadObjectProgram(c, p.Name)
				rec.Suite, rec.Feature = suiteObjects, dir+"/"+filepath.Base(file)+":"+p.Name
				emit(t, rec, false)
			}
		}
	}
}

// loadObjectProgram loads the program name of c. The record is inconclusive
// when the load does not get to the program, for instance because a map of c
// cannot be created.
func loadObjectProgram(c *object.Collection, name string) loadcheck.Record {
	kc, err := loadcheck.LoadCollection(c, []string{name}, loadcheck.WithLogLevel(1))
	if err != nil {
		return loadcheck.Record{Verdict: loadcheck.VerdictInconclusive, Detail: clip(err.Error())}
	}
	defer func() { _ = kc.Close() }()

	res := kc.Results[name]
	if res.Loaded {
		return loadcheck.Record{Verdict: loadcheck.VerdictPresent, Loaded: true}
	}
	rec := loadcheck.Record{Verdict: loadcheck.VerdictAbsent, Errno: int(res.Errno), Detail: clip(res.Errno.Error())}
	if len(res.Errors) > 0 {
		rec.Detail = clip(res.Errors[len(res.Errors)-1].String())
	} else if res.Errno == syscall.EINVAL && res.Log == "" {
		rec.Detail = "EINVAL without a verifier log"
	}
	return rec
}
