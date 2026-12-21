//go:build linux

package loadcheck_test

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/internal/harness/loadcheck"
)

// suiteVerifierClang is the suite of the records of TestVerifierClangFixtures.
const suiteVerifierClang = "verifier-clang"

// clangSectionTypes maps the section of a clang fixture (the last part of
// its name) to the program type that it is loaded as. The "text" fixtures
// are the code of a subprogram, not an entry point: they are loaded as a
// socket filter as well, and whatever the kernel says is the answer.
var clangSectionTypes = map[string]loadcheck.ProgType{
	"socket": loadcheck.ProgSocketFilter,
	"tc":     loadcheck.ProgSchedCLS,
	"text":   loadcheck.ProgSocketFilter,
}

// TestVerifierClangFixtures loads the little-endian machine code fixtures of
// ebpf/testdata/clang into the running kernel and writes one record per
// fixture: the kernel's verdict on code that clang produced. The relocations
// are not applied, so a helper call or a pseudo-call may be rejected for that
// reason, and that is the answer. Like the selftest corpus it runs only on a
// kernel that can be thrown away (LOADCHECK_DISPOSABLE_KERNEL=1).
func TestVerifierClangFixtures(t *testing.T) {
	needEBPF(t)
	if os.Getenv("LOADCHECK_DISPOSABLE_KERNEL") != "1" {
		t.Skip("bulk loads can crash a kernel: set LOADCHECK_DISPOSABLE_KERNEL=1 to run them on a kernel you can lose (bpf-loadcheck run does)")
	}
	dir := repoPath("ebpf", "testdata", "clang")
	files, err := filepath.Glob(filepath.Join(dir, "*.bpfel.*.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Skipf("no clang fixtures in %s", dir)
	}
	for _, file := range files {
		name := strings.TrimSuffix(filepath.Base(file), ".bin")
		rec := loadcheck.Record{Suite: suiteVerifierClang, Feature: name}
		inconclusive := func(reason, detail string) {
			rec.Verdict, rec.Reason, rec.Detail = loadcheck.VerdictInconclusive, reason, clip(detail)
		}

		section := name[strings.LastIndex(name, ".")+1:]
		typ, ok := clangSectionTypes[section]
		raw, err := os.ReadFile(file)
		var insns []ebpf.Instruction
		if err == nil {
			insns, err = ebpf.Decode(raw, binary.LittleEndian)
		}
		switch {
		case !ok:
			inconclusive(loadcheck.ReasonUnknownSection, section)
		case err != nil:
			inconclusive("decode-failed", err.Error())
		default:
			res, err := load(t, name, loadcheck.ProgramSpec{
				Type: typ, Name: "fixture", Instructions: insns,
			}, loadcheck.WithLogLevel(1), loadcheck.WithLogBuffer(1<<16, 1<<24))
			switch {
			case errors.Is(err, loadcheck.ErrEBPFUnavailable):
				inconclusive(loadcheck.ReasonDenied, err.Error())
			case err != nil:
				t.Errorf("%s: %v", name, err)
				inconclusive("harness-error", err.Error())
			default:
				rec.Release = res.Release
				rec.Loaded = res.Loaded
				rec.Errno = int(res.Errno)
				rec.Verdict = loadcheck.VerdictAbsent
				if res.Loaded {
					rec.Verdict = loadcheck.VerdictPresent
					break
				}
				rec.Detail = clip(res.Errno.Error())
				if len(res.Errors) > 0 {
					rec.Detail = clip(res.Errors[len(res.Errors)-1].String())
					for _, e := range res.Errors {
						rec.VerifierErrors = append(rec.VerifierErrors, clip(e.String()))
					}
				} else if res.Errno == syscall.EINVAL && res.Log == "" {
					rec.Detail = clip("EINVAL without a verifier log")
				}
			}
		}
		emit(t, rec, false)
	}
}
