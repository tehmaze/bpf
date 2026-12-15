//go:build linux

package loadcheck_test

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/loadcheck"
)

// helperProbeTypes are the program types a helper is tried in. Between them
// they allow nearly every helper; the tracing, LSM, struct_ops and ext types
// are left out because they need a BTF attach target.
var helperProbeTypes = []struct {
	typ    loadcheck.ProgType
	attach uint32
}{
	{loadcheck.ProgSocketFilter, 0},
	{loadcheck.ProgSchedCLS, 0},
	{loadcheck.ProgXDP, 0},
	{loadcheck.ProgKprobe, 0},
	{loadcheck.ProgTracepoint, 0},
	{loadcheck.ProgPerfEvent, 0},
	{loadcheck.ProgRawTracepoint, 0},
	{loadcheck.ProgCgroupSKB, 0},
	{loadcheck.ProgCgroupSock, 2},     // BPF_CGROUP_INET_SOCK_CREATE
	{loadcheck.ProgCgroupSockAddr, 8}, // BPF_CGROUP_INET4_BIND
	{loadcheck.ProgCgroupSockopt, 21}, // BPF_CGROUP_GETSOCKOPT
	{loadcheck.ProgCgroupSysctl, 18},  // BPF_CGROUP_SYSCTL
	{loadcheck.ProgCgroupDevice, 6},   // BPF_CGROUP_DEVICE
	{loadcheck.ProgSockOps, 3},        // BPF_CGROUP_SOCK_OPS
	{loadcheck.ProgSKSKB, 0},
	{loadcheck.ProgSKMsg, 7}, // BPF_SK_MSG_VERDICT
	{loadcheck.ProgSKReuseport, 0},
	{loadcheck.ProgSKLookup, 36}, // BPF_SK_LOOKUP
	{loadcheck.ProgFlowDissector, 0},
	{loadcheck.ProgLWTIn, 0},
	{loadcheck.ProgLWTXmit, 0},
	{loadcheck.ProgLWTSeg6Local, 0},
	{loadcheck.ProgLircMode2, 0},
	{loadcheck.ProgSyscall, 0},
	{loadcheck.ProgNetfilter, 0},
}

var (
	// reAbsent is the verifier's answer to a helper ID it has no entry for,
	// whatever the program type.
	reAbsent = regexp.MustCompile(`invalid func`)

	// reNotHere is its answer to a helper that exists, but that the program
	// type may not call.
	reNotHere = regexp.MustCompile(`unknown func|cannot use helper|not allowed|is not permitted|not supported`)

	// reNamed picks the helper's name out of that answer. The verifier
	// prints the name it has for the ID, "unknown" when the ID is past the
	// end of its table, so a real name proves that the kernel has the ID
	// even though the type may not call it.
	reNamed = regexp.MustCompile(`(?:unknown func|cannot use helper) bpf_(\w+)#\d+`)

	// reCall is the verifier's trace of the call instruction: proof that it
	// got as far as the helper.
	reCall = regexp.MustCompile(`\(85\) call `)
)

type helperProbe struct {
	verdict string
	typ     loadcheck.ProgType
	detail  string
}

// probeHelper finds out whether the kernel has the helper with the given ID
// by calling it, with garbage arguments, from every program type until one
// lets the verifier reach the call and look at the arguments. A verifier
// that says "invalid func" has never heard of the ID.
func probeHelper(t testing.TB, id int32) helperProbe {
	t.Helper()
	prog := []ebpf.Instruction{ebpf.CallImm(id), ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}
	var restricted []string
	for _, pt := range helperProbeTypes {
		res, err := loadcheck.LoadEBPF(loadcheck.ProgramSpec{Type: pt.typ, AttachType: pt.attach, Instructions: prog})
		if err != nil {
			t.Skipf("harness: %v", err)
		}
		switch {
		case res.Loaded:
			return helperProbe{loadcheck.VerdictPresent, pt.typ, "loaded"}
		case reAbsent.MatchString(res.Log):
			return helperProbe{loadcheck.VerdictAbsent, pt.typ, lastError(res)}
		case !reCall.MatchString(res.Log):
			// The type itself was refused (attach type, kernel config).
			restricted = append(restricted, pt.typ.String()+": "+res.Errno.Error())
		case reNotHere.MatchString(res.Log) && reNamed.MatchString(res.Log) && reNamed.FindStringSubmatch(res.Log)[1] != "unknown":
			return helperProbe{loadcheck.VerdictPresent, pt.typ, "known to the kernel, but not callable from " + pt.typ.String() + ": " + lastError(res)}
		case reNotHere.MatchString(res.Log):
			restricted = append(restricted, pt.typ.String()+": "+lastError(res))
		default:
			return helperProbe{loadcheck.VerdictPresent, pt.typ, lastError(res)}
		}
	}
	return helperProbe{loadcheck.VerdictInconclusive, 0, "not callable from the program types tried: " + strings.Join(restricted[:min(3, len(restricted))], "; ")}
}

// TestOracleHelpers is the Phase 8c oracle for the helper table: each
// helper of ebpf.HelperSince must exist on the running kernel iff the
// kernel is at least as new as the table says.
func TestOracleHelpers(t *testing.T) {
	needEBPF(t)
	k := kernel()
	var counts = map[string]int{}
	for id := int32(1); id < 1000; id++ {
		name, ok := ebpf.HelperName(id)
		if !ok {
			continue
		}
		since, _ := ebpf.HelperSince(id)
		p := probeHelper(t, id)
		counts[p.verdict]++
		rec := loadcheck.Record{
			Suite: "helper", Feature: "helper:" + name,
			Since: since.String(), Expected: expectation(since, k),
			Verdict: p.verdict, Loaded: p.detail == "loaded",
			Detail: fmt.Sprintf("id %d, %v: %s", id, p.typ, p.detail),
		}
		if record(t, rec) {
			t.Errorf("helper %s (%d): library says since %v, kernel %v says %s: %s", name, id, since, k, p.verdict, p.detail)
		}
	}
	t.Logf("helpers on kernel %v: %v", k, counts)
	if counts[loadcheck.VerdictInconclusive] > counts[loadcheck.VerdictPresent]/4+counts[loadcheck.VerdictAbsent] {
		t.Errorf("too many helpers are inconclusive: %v", counts)
	}
}

// TestOracleHelperUnknownID checks the classification itself: an ID no
// kernel has must come out absent, and its log is the signature of absence.
func TestOracleHelperUnknownID(t *testing.T) {
	needEBPF(t)
	prog := []ebpf.Instruction{ebpf.CallImm(99999), ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}
	res, err := load(t, "", loadcheck.ProgramSpec{Type: loadcheck.ProgSocketFilter, Instructions: prog})
	if err != nil {
		t.Fatal(err)
	}
	if res.Loaded || !reAbsent.MatchString(res.Log) {
		t.Errorf("helper 99999: loaded=%v, log:\n%s", res.Loaded, res.Log)
	}
	// And a helper every kernel has, for the other side.
	prog = []ebpf.Instruction{ebpf.CallImm(7), ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}
	res, err = load(t, "known", loadcheck.ProgramSpec{Type: loadcheck.ProgSocketFilter, Instructions: prog})
	if err != nil || !res.Loaded {
		t.Errorf("get_prandom_u32: %v loaded=%v\n%s", err, res.Loaded, res.Log)
	}
}
