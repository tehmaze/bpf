//go:build linux

package loadcheck

import (
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"errors"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestOracleCpumaskKfuncs compares bpf_cpumask_create, _acquire, _release,
// _set_cpu and _test_cpu (Linux 6.3) of the kernel with the interpreter's.
//
// Each case of cpCases is a sleepable syscall program (cpumask_kfunc_progs_test.go)
// that stores every result of bpf_cpumask_test_cpu in map 0. The kernel runs
// it with BPF_PROG_TEST_RUN; the interpreter runs the same instructions with
// WithKernel of the running kernel and the CPU count the kernel has
// (nr_cpu_ids, the highest possible CPU plus one), and the bytes must agree.
// The cases cover an empty mask, setting and testing, other CPUs, setting
// twice, the numbers around the count and 64, 8191, 8192, 1<<31 and all ones,
// acquire and release in both orders and several masks at once. A bool has
// one byte, so only the low byte of a result is compared.
//
// On every kernel the test also checks the release table: before 6.3 the
// kernel has no such function in its BTF and the interpreter must refuse the
// program with ErrUnsupportedByKernel; from 6.3 on the interpreter must run it
// and the kernel must load it, unless it does not offer the kfuncs to syscall
// programs, which the test records and skips.
//
// Run with: go test ./loadcheck -run TestOracleCpumaskKfuncs
func TestOracleCpumaskKfuncs(t *testing.T) {
	needDisposableMaps(t)
	kv, _ := RunningKernel()
	vmlinux, berr := btf.LoadFile(btf.KernelPath)
	cpus := cpPossibleCPUs(t)
	for _, c := range cpCases() {
		t.Run(c.name, func(t *testing.T) {
			cpOracle(t, kv, c.built(int32(cpus)), cpus, vmlinux, berr) //nolint:gosec // small
		})
	}
}

// cpPossibleCPUs is nr_cpu_ids: the highest of /sys/devices/system/cpu/possible
// plus one.
func cpPossibleCPUs(t *testing.T) uint32 {
	t.Helper()
	b, err := os.ReadFile("/sys/devices/system/cpu/possible")
	if err != nil {
		t.Skipf("no list of possible CPUs: %v", err)
	}
	s := strings.TrimSpace(string(b))
	if i := strings.LastIndexAny(s, "-,"); i >= 0 {
		s = s[i+1:]
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		t.Skipf("cannot read the possible CPUs %q: %v", b, err)
	}
	return uint32(n + 1) //nolint:gosec // small
}

func cpOracle(t *testing.T, kv bpf.KernelVersion, b cpBuilt, cpus uint32, vmlinux *btf.Spec, berr error) {
	t.Helper()
	since := b.since()
	lacks := !kv.AtLeast(since)

	// The interpreter's gate follows the release on every kernel.
	want, merr := b.model(kv, cpus)
	switch {
	case lacks && !errors.Is(merr, ebpf.ErrUnsupportedByKernel):
		t.Errorf("kernel %v predates %v: the interpreter answers %v, want ErrUnsupportedByKernel", kv, since, merr)
	case !lacks && merr != nil:
		t.Fatalf("the interpreter fails the program on %v: %v", kv, merr)
	}

	if berr != nil || vmlinux == nil {
		t.Skipf("the kernel has no vmlinux BTF to resolve kfuncs: %v", berr)
	}
	ids := make(map[string]int32, len(cpNames))
	for _, n := range cpNames {
		f := vmlinux.Func(n)
		if f == nil {
			if !lacks {
				t.Errorf("kernel %v: the BTF has no function %s, which the table dates to %v", kv, n, since)
			} else {
				t.Logf("kernel %v: no %s in the BTF, as the table says (since %v)", kv, n, since)
			}
			return
		}
		ids[n] = int32(f.ID) //nolint:gosec // a BTF id
	}

	prog, res, err := LoadProgram(ProgramSpec{
		Type: progs.TypeSyscall, Flags: bpfFSleepable, Name: "cporacle", Instructions: b.kernelInsns(ids), Maps: b.mapSpecs(),
	}, WithLogLevel(1))
	if err != nil {
		t.Skipf("creating the maps: %v", err)
	}
	if prog == nil {
		switch {
		case lacks:
			t.Logf("kernel %v refuses the program, as the table says (since %v): %s", kv, since, lastLogLine(res.Log))
		case dkRefusal.MatchString(res.Log):
			t.Skipf("the kernel does not offer the kfuncs to syscall programs: %s", lastLogLine(res.Log))
		default:
			t.Errorf("kernel %v refuses the program (table: since %v): %v\n%s", kv, since, res.Errno, res.Log)
		}
		return
	}
	t.Cleanup(func() { _ = prog.Close() })
	if lacks {
		t.Errorf("kernel %v predates %v but loads a program that calls the cpumask kfuncs", kv, since)
		return
	}
	if _, err := prog.TestRunWith(TestRunOptions{}); err != nil {
		t.Fatalf("kernel test run: %v", err)
	}
	got := dynKernelMap(t, prog.maps[0], cpValue)
	for i := range b.slots {
		if cpBit(want, i) != cpBit(got, i) {
			t.Errorf("result %d (%s) with %d CPUs: interpreter %d, kernel %d", i, b.labels[i], cpus, cpBit(want, i), cpBit(got, i))
		}
	}
}

// kernelInsns replaces the extern indexes of the calls by BTF ids.
func (b cpBuilt) kernelInsns(ids map[string]int32) []ebpf.Instruction {
	out := slices.Clone(b.insns)
	for i := range out {
		if out[i].Op == ebpf.OpCall && out[i].Src == ebpf.CallKfunc {
			out[i].Imm = ids[cpNames[out[i].Imm]]
		}
	}
	return out
}
