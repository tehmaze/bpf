//go:build linux

package loadcheck_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/internal/harness/loadcheck"
	"github.com/tehmaze/bpf/support/kernel"
)

// releases is every kernel release the library's tables know, oldest first.
var releases = func() []bpf.KernelVersion {
	rs := []bpf.KernelVersion{{Major: 4, Minor: 19}}
	for m := uint16(0); m <= 19; m++ {
		rs = append(rs, bpf.KernelVersion{Major: 5, Minor: m})
	}
	for m := uint16(0); m <= 12; m++ {
		rs = append(rs, bpf.KernelVersion{Major: 6, Minor: m})
	}
	return rs
}()

// predictedSince asks the library's own verifier (ebpf.WithKernel) from
// which release on prog is not refused as "unsupported by the kernel". Other
// complaints are ignored, as the programs of some checks (a kfunc call) are
// not valid for the library's VM.
func predictedSince(prog []ebpf.Instruction, mm ...maps.Map) (bpf.KernelVersion, bool) {
	for _, k := range releases {
		if !errors.Is(ebpf.Validate(prog, ebpf.WithKernel(k), ebpf.WithMaps(mm...)), ebpf.ErrUnsupportedByKernel) {
			return k, true
		}
	}
	return bpf.KernelVersion{}, false
}

// backports lists features that a stable series has although the mainline
// release the table names is newer: Linux 6.1.y got the 32-bit offset jump
// (gotol) in a stable update, as the dependency of a check_cfg fix (commit
// 2c795ce09042 in linux-6.1.y, a backport of 4cd58e9af8b9; present in
// v6.1.80, absent in v6.1.70). The mainline table cannot be right for it on
// 6.1, so such a check is recorded as inconclusive there, with the reason.
var backports = map[string]map[string]string{
	"gotol": {"6.1": "stable backport of 4cd58e9af8b9 (linux-6.1.y commit 2c795ce09042, between 6.1.70 and 6.1.80)"},
}

// TestOracleISA is the Phase 8c oracle for the instruction set: every
// feature of the library's table is loaded on the running kernel and must be
// present exactly when the kernel is at least as new as the table says. One
// kernel checks one side of each boundary; the runner (cmd/bpf-loadcheck)
// runs it on many. The programs, the controls and the verdicts are those of
// loadcheck.Probe.
func TestOracleISA(t *testing.T) {
	needEBPF(t)
	k := runningKernel()
	for _, c := range loadcheck.ISAChecks() {
		t.Run(c.Name, func(t *testing.T) {
			var mm []maps.Map
			for _, m := range c.Maps {
				mm = append(mm, maps.NewArray(m.ValueSize, m.MaxEntries))
			}
			since, predicted := predictedSince(c.Prog, mm...)
			rec := loadcheck.Record{Suite: "isa", Feature: c.Name}
			if predicted {
				rec.Since = since.String()
				rec.Expected = expectation(since, k)
			}
			out, err := loadcheck.RunISACheck(c.Name)
			if err != nil {
				t.Skipf("harness: %v", err)
			}
			dumpLog(t, "", out.Result.Log)
			dumpLog(t, "control", out.ControlResult.Log)
			res := out.Result
			rec.Loaded, rec.Errno = res.Loaded, int(res.Errno)
			switch out.State {
			case kernel.Present:
				rec.Verdict = loadcheck.VerdictPresent
			case kernel.Absent:
				rec.Verdict = loadcheck.VerdictAbsent
				rec.Detail = out.Detail
			default:
				rec.Verdict = loadcheck.VerdictInconclusive
				rec.Detail = out.Why
			}
			if why, ok := backports[c.Name][k.String()]; ok && res.Loaded && rec.Expected == loadcheck.VerdictAbsent {
				rec.Verdict = loadcheck.VerdictInconclusive
				rec.Detail = "loads although the mainline release is " + rec.Since + ": " + why
			}
			if !predicted {
				t.Errorf("the library's verifier rejects the %s program even for the newest kernel", c.Name)
			}
			if record(t, rec) {
				t.Errorf("%s: library says since %v, kernel %v says %s (%s)\n%s",
					c.Name, since, k, rec.Verdict, rec.Detail, strings.TrimSpace(res.Log))
			}
		})
	}
}
