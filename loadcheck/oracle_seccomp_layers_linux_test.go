//go:build linux && (amd64 || arm64 || riscv64)

package loadcheck_test

import (
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/tehmaze/bpf/cbpf"
	"github.com/tehmaze/bpf/seccomp"
	"github.com/tehmaze/bpf/seccomp/policy"
)

// Oracle 5 of the policy language against the kernel: a policy with layers
// compiles to one filter (seccomp.Stack) and to one filter per layer
// (CompileLayers). The kernel must give every call the same verdict either
// way, and the verdict Evaluate predicts.
//
// No call under test runs. Each probe carries a marker in its sixth
// argument, and the oldest filter of the child, installed before the
// policy, fails every call with the marker with errno 4094. The kernel keeps
// the most restrictive class of all filters and, between filters of one
// class, the newest: a deny of the policy (an errno, a trap, a kill) shows
// as itself, and a verdict that would run the call (allow, log, trace,
// notify) shows as errno 4094. The calls of the child itself carry no
// marker and pass that filter.

const (
	// layersMarker is the sixth argument of every probe.
	layersMarker = 0x2bad1dea_5ec0c0de

	// layersHidden is the errno of the marker filter. Go's system call
	// stub takes a return of -4095 for a result, not an error, so the
	// largest errno it reports is 4094.
	layersHidden = 4094
)

// markerFilter fails calls whose sixth argument is layersMarker with
// errno layersHidden and allows the others.
func markerFilter() []cbpf.RawInstruction {
	const (
		ld  = 0x20 // BPF_LD | BPF_W | BPF_ABS
		jeq = 0x15 // BPF_JMP | BPF_JEQ | BPF_K
		ret = 0x06 // BPF_RET | BPF_K
	)
	arg5 := uint32(16 + 8*5) // offsetof(struct seccomp_data, args[5]), little endian
	return []cbpf.RawInstruction{
		{Op: ld, K: arg5},
		{Op: jeq, Jt: 0, Jf: 3, K: uint32(layersMarker & 0xffffffff)},
		{Op: ld, K: arg5 + 4},
		{Op: jeq, Jt: 0, Jf: 1, K: uint32(layersMarker >> 32)},
		{Op: ret, K: uint32(seccomp.ActErrno(layersHidden))},
		{Op: ret, K: uint32(seccomp.ActAllow)},
	}
}

// layersProbe is one call: its number and the first five arguments.
type layersProbe struct {
	nr   int32
	args [5]uint64
}

// layersOutcome is what the kernel did with a probe: an errno, or "sigsys"
// for a kill or a trap, which end the child either way.
type layersOutcome string

// runLayers installs the marker filter and progs in children and returns
// the outcome of every probe, starting a new child after one that a probe
// ended.
func runLayers(t *testing.T, progs [][]cbpf.RawInstruction, probes []layersProbe) []layersOutcome {
	t.Helper()
	all := append([][]cbpf.RawInstruction{markerFilter()}, progs...)
	calls := make([]sysCall, len(probes))
	for i, p := range probes {
		calls[i].nr = uint64(int64(p.nr))
		copy(calls[i].args[:], p.args[:])
		calls[i].args[5] = layersMarker
	}
	out := make([]layersOutcome, len(probes))
	for start := 0; start < len(probes); {
		run := runUnderFilters(t, all, calls[start:])
		for i, e := range run.errnos {
			out[start+i] = layersOutcome(strconv.FormatUint(uint64(e), 10))
		}
		dead := start + run.done
		if dead == len(probes) {
			break
		}
		// A probe ended the child: by SIGSYS (kill), or through the Go
		// runtime's report of an unexpected SIGSYS (trap).
		var ee *exec.ExitError
		sigsys := errors.As(run.err, &ee) && (ee.Sys().(syscall.WaitStatus).Signal() == syscall.SIGSYS || strings.Contains(run.stderr, "SIGSYS"))
		if !sigsys {
			t.Fatalf("child at probe %d: %v: %s", dead, run.err, run.stderr)
		}
		out[dead] = "sigsys"
		start = dead + 1
	}
	return out
}

// expectLayers is what the kernel should do with a probe, from Evaluate of
// the parts: the marker filter is the oldest.
func expectLayers(a seccomp.Arch, parts []*seccomp.Policy, p layersProbe) layersOutcome {
	d := &seccomp.Data{NR: p.nr, Arch: a.AuditArch()}
	copy(d.Args[:], p.args[:])
	d.Args[5] = layersMarker
	verdicts := []seccomp.Action{seccomp.ActErrno(layersHidden)}
	for _, part := range parts {
		verdicts = append(verdicts, part.Evaluate(a, d))
	}
	v := seccomp.CombineVerdicts(verdicts...)
	switch v.Kind() {
	case seccomp.ActErrnoBase:
		return layersOutcome(strconv.Itoa(int(v.Data())))
	case seccomp.ActKillProcess, seccomp.ActKillThread, seccomp.ActTrap:
		return "sigsys"
	}
	return layersOutcome(fmt.Sprintf("unexpected %v", v))
}

// layersProbes are every call number of a with zero arguments, and the
// boundary values of every condition of the policies on the calls they
// name.
func layersProbes(t *testing.T, a seccomp.Arch, ps ...*seccomp.Policy) []layersProbe {
	t.Helper()
	maxNR := int32(0)
	for _, nr := range a.Syscalls() {
		maxNR = max(maxNR, nr)
	}
	// Kernels with the seccomp passthrough of uretprobe (6.14, and its
	// backports to stable) run it whatever the filters say, and it raises
	// SIGILL outside a uretprobe trampoline. The uprobe syscall (x86_64
	// 336, newer than the syscall tables) has the same passthrough and
	// answers EPROTO outside a uprobe trampoline, so the filters never see
	// either call.
	uretprobe, _ := a.Syscall("uretprobe")
	const uprobeX86_64 = 336
	var probes []layersProbe
	for nr := range maxNR + 17 {
		if a == seccomp.ArchX86_64 && (nr == uretprobe || nr == uprobeX86_64) {
			continue
		}
		probes = append(probes, layersProbe{nr: nr})
	}
	for _, p := range ps {
		for _, r := range p.Rules {
			nr, ok := a.Syscall(r.Syscall)
			if !ok || (len(r.Arches) > 0 && !slices.Contains(r.Arches, a)) {
				continue
			}
			for _, c := range r.Conds {
				if c.Arg == 5 {
					t.Fatalf("%s: a condition on argument 5, which the probes use for the marker", r.Syscall)
				}
				vals := []uint64{c.Value - 1, c.Value, c.Value + 1, c.Value | 1<<32}
				if c.Op == seccomp.OpMaskedEqual {
					vals = []uint64{c.ValueTwo, c.ValueTwo ^ c.Value, c.Value, ^c.Value}
				}
				for _, v := range vals {
					pr := layersProbe{nr: nr}
					pr.args[c.Arg] = v
					probes = append(probes, pr)
				}
			}
		}
	}
	return probes
}

// TestOracleSeccompLayers installs a layered policy of the language as one
// stacked filter and as one filter per layer, and compares the kernel's
// verdicts on every call number and on the boundary values of every
// condition.
func TestOracleSeccompLayers(t *testing.T) {
	needSeccomp(t)
	arch := nativeArch(t)
	for _, file := range []string{
		repoPath("seccomp", "policy", "testdata", "examples", "echo-server.yaml"),
		repoPath("seccomp", "policy", "testdata", "layers", "top.yaml"),
	} {
		t.Run(strings.TrimSuffix(file[strings.LastIndex(file, "/")+1:], ".yaml"), func(t *testing.T) {
			f, err := policy.ParseFile(file, policy.ParseOptions{})
			if err != nil {
				t.Fatal(err)
			}
			c, err := f.Documents[0].Compile(policy.Target{Architectures: []string{arch.String()}})
			if err != nil {
				t.Fatal(err)
			}
			stacked, err := c.BPF()
			if err != nil {
				t.Fatal(err)
			}
			layers, err := c.CompileLayers()
			if err != nil {
				t.Fatal(err)
			}
			pols := []*seccomp.Policy{c.Policy}
			for _, l := range c.Layers {
				pols = append(pols, l.Compiled)
			}
			probes := layersProbes(t, arch, pols...)

			one := runLayers(t, [][]cbpf.RawInstruction{stacked}, probes)
			sep := runLayers(t, layers, probes)

			diffs := 0
			tally := map[string]int{}
			for i, p := range probes {
				name, _ := arch.SyscallName(p.nr)
				// Evaluate of the stacked policy; the Go tests show it
				// is that of the layers.
				want := expectLayers(arch, []*seccomp.Policy{c.Policy}, p)
				tally[fmt.Sprintf("%s/%s/%s", one[i], sep[i], want)]++
				if one[i] != sep[i] || one[i] != want {
					if diffs++; diffs <= 10 {
						t.Errorf("%s (%d) args %#x: one filter %s, %d filters %s, Evaluate %s", name, p.nr, p.args, one[i], len(layers), sep[i], want)
					}
				}
			}
			t.Logf("outcomes one/separate/Evaluate: %v", tally)
			t.Logf("%d probes, %d programs of %v instructions against one of %d", len(probes), len(layers), lens(layers), len(stacked))
		})
	}
}

func lens(progs [][]cbpf.RawInstruction) []int {
	out := make([]int, len(progs))
	for i, p := range progs {
		out[i] = len(p)
	}
	return out
}
