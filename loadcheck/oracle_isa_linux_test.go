//go:build linux

package loadcheck_test

import (
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/loadcheck"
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
		if !errors.Is(ebpf.Verify(prog, ebpf.WithKernel(k), ebpf.WithMaps(mm...)), ebpf.ErrUnsupportedByKernel) {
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

// isaCheck is one instruction set feature, as a program that uses it and a
// control that is the same program without it. The control tells apart
// "the kernel lacks the feature" from "the program is wrong for this
// kernel": a rejection only counts when the control loads.
type isaCheck struct {
	name    string
	prog    []ebpf.Instruction
	control []ebpf.Instruction
	maps    []loadcheck.MapSpec

	// present matches the verifier log of a rejection that proves the
	// kernel knows the feature but refuses this use of it (for instance a
	// kfunc call with a BTF id that does not exist).
	present *regexp.Regexp

	// blocked matches rejections that say nothing about the feature.
	blocked *regexp.Regexp
}

func isaChecks() []isaCheck {
	r0, r1, r2, r10 := ebpf.R0, ebpf.R1, ebpf.R2, ebpf.R10
	// A stack slot, initialised, and a source register for the atomics.
	atomicProg := func(op ebpf.Instruction) []ebpf.Instruction {
		return []ebpf.Instruction{
			ebpf.StDW(r10, -8, 0), ebpf.Mov64Imm(r0, 0), ebpf.Mov64Imm(r2, 1), op, ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
		}
	}
	atomic := func(name string, op ebpf.Instruction, plain ebpf.Instruction) isaCheck {
		return isaCheck{name: name, prog: atomicProg(op), control: atomicProg(plain)}
	}
	stxw, stxdw := ebpf.StxW(r10, r2, -8), ebpf.StxDW(r10, r2, -8)
	jit := regexp.MustCompile(`without JIT|JIT.*(disabled|required)|not allowed for|not supported`)
	return []isaCheck{
		{
			name:    "jmp32",
			prog:    []ebpf.Instruction{ebpf.Mov64Imm(r0, 0), ebpf.Jeq32Imm(r0, 0, 0), ebpf.Exit()},
			control: []ebpf.Instruction{ebpf.Mov64Imm(r0, 0), ebpf.JeqImm(r0, 0, 0), ebpf.Exit()},
		},
		{
			name:    "call_local",
			prog:    []ebpf.Instruction{ebpf.Mov64Imm(r0, 0), ebpf.CallRel(1), ebpf.Exit(), ebpf.Mov64Imm(r0, 0), ebpf.Exit()},
			control: ret0(),
			blocked: jit,
		},
		{
			name:    "ldimm64_map_value",
			prog:    []ebpf.Instruction{ebpf.LdMapValue(r1, 0, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit()},
			control: []ebpf.Instruction{ebpf.LdMapFD(r1, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit()},
			maps:    []loadcheck.MapSpec{{Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1}},
		},
		{
			name: "call_kfunc",
			prog: []ebpf.Instruction{
				ebpf.Mov64Imm(r0, 0), {Op: ebpf.OpCall, Src: ebpf.CallKfunc, Imm: 1}, ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
			},
			control: ret0(),
			// The BTF id is made up: a kernel with kfuncs complains about
			// BTF or the function, one without them about the helper.
			present: regexp.MustCompile(`(?i)btf|kernel function|kfunc|kernel func`),
		},
		atomic("atomic_add32", ebpf.AtomicAdd32(r10, r2, -8), stxw),
		atomic("atomic_logic", ebpf.AtomicOr64(r10, r2, -8), stxdw),
		atomic("atomic_fetch", ebpf.AtomicFetchAdd64(r10, r2, -8), stxdw),
		atomic("atomic_xchg", ebpf.AtomicXchg64(r10, r2, -8), stxdw),
		atomic("atomic_cmpxchg", ebpf.AtomicCmpXchg64(r10, r2, -8), stxdw),
		{
			name: "memsx",
			prog: []ebpf.Instruction{
				ebpf.StDW(r10, -8, 0), ebpf.LdxsB(r2, r10, -8), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
			},
			control: []ebpf.Instruction{
				ebpf.StDW(r10, -8, 0), ebpf.LdxB(r2, r10, -8), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
			},
		},
		{
			name:    "sdiv",
			prog:    []ebpf.Instruction{ebpf.Mov64Imm(r0, 6), ebpf.SDiv64Imm(r0, 2), ebpf.Exit()},
			control: []ebpf.Instruction{ebpf.Mov64Imm(r0, 6), ebpf.Div64Imm(r0, 2), ebpf.Exit()},
		},
		{
			name:    "movsx",
			prog:    []ebpf.Instruction{ebpf.Mov64Imm(r2, 5), ebpf.MovSX64(r0, r2, 8), ebpf.Exit()},
			control: []ebpf.Instruction{ebpf.Mov64Imm(r2, 5), ebpf.Mov64Reg(r0, r2), ebpf.Exit()},
		},
		{
			name:    "bswap",
			prog:    []ebpf.Instruction{ebpf.Mov64Imm(r0, 0), ebpf.Bswap(r0, 64), ebpf.Exit()},
			control: []ebpf.Instruction{ebpf.Mov64Imm(r0, 0), ebpf.Be(r0, 64), ebpf.Exit()},
		},
		{
			name: "gotol",
			// A "gotol +0" would verify as a no-op even where the jump
			// is not understood; this program only verifies if the
			// jump skips a read of the uninitialised r9. The jeq is
			// never taken, which keeps the skipped instruction
			// reachable for the CFG check.
			prog: []ebpf.Instruction{
				ebpf.Mov64Imm(r0, 0), ebpf.JeqImm(r0, 1, 1), ebpf.Gotol(1), ebpf.Mov64Reg(r0, ebpf.R9), ebpf.Exit(),
			},
			control: []ebpf.Instruction{
				ebpf.Mov64Imm(r0, 0), ebpf.JeqImm(r0, 1, 1), ebpf.JA(1), ebpf.Mov64Reg(r0, ebpf.R9), ebpf.Exit(),
			},
		},
	}
}

func lastError(res loadcheck.Result) string {
	if n := len(res.Errors); n > 0 {
		return res.Errors[n-1].String()
	}
	return res.Errno.Error()
}

// TestOracleISA is the Phase 8c oracle for the instruction set: every
// feature of the library's table is loaded on the running kernel and must be
// present exactly when the kernel is at least as new as the table says. One
// kernel checks one side of each boundary; the runner (cmd/bpf-loadcheck)
// runs it on many.
func TestOracleISA(t *testing.T) {
	needEBPF(t)
	k := kernel()
	for _, c := range isaChecks() {
		t.Run(c.name, func(t *testing.T) {
			var mm []maps.Map
			for _, m := range c.maps {
				mm = append(mm, maps.NewArray(m.ValueSize, m.MaxEntries))
			}
			since, predicted := predictedSince(c.prog, mm...)
			rec := loadcheck.Record{Suite: "isa", Feature: c.name}
			if predicted {
				rec.Since = since.String()
				rec.Expected = expectation(since, k)
			}
			spec := loadcheck.ProgramSpec{Type: loadcheck.ProgSocketFilter, Maps: c.maps, Instructions: c.prog}
			res, err := load(t, "", spec)
			if err != nil {
				t.Skipf("harness: %v", err)
			}
			rec.Loaded, rec.Errno = res.Loaded, int(res.Errno)
			switch {
			case res.Loaded:
				rec.Verdict = loadcheck.VerdictPresent
			default:
				spec.Instructions = c.control
				ctl, err := load(t, "control", spec)
				rec.Detail = lastError(res)
				switch {
				case err != nil:
					t.Skipf("harness: %v", err)
				case !ctl.Loaded:
					rec.Verdict = loadcheck.VerdictInconclusive
					rec.Detail = "the control program was rejected too: " + lastError(ctl)
				case c.blocked != nil && c.blocked.MatchString(res.Log):
					rec.Verdict = loadcheck.VerdictInconclusive
					rec.Detail = "rejected for another reason: " + lastError(res)
				case c.present != nil && c.present.MatchString(res.Log):
					rec.Verdict = loadcheck.VerdictPresent
				default:
					rec.Verdict = loadcheck.VerdictAbsent
				}
			}
			if why, ok := backports[c.name][k.String()]; ok && res.Loaded && rec.Expected == loadcheck.VerdictAbsent {
				rec.Verdict = loadcheck.VerdictInconclusive
				rec.Detail = "loads although the mainline release is " + rec.Since + ": " + why
			}
			if !predicted {
				t.Errorf("the library's verifier rejects the %s program even for the newest kernel", c.name)
			}
			if record(t, rec) {
				t.Errorf("%s: library says since %v, kernel %v says %s (%s)\n%s",
					c.name, since, k, rec.Verdict, rec.Detail, strings.TrimSpace(res.Log))
			}
		})
	}
}
