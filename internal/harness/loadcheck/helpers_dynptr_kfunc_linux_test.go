//go:build linux

package loadcheck

import (
	"bytes"
	"errors"
	"regexp"
	"slices"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestOracleDynptrKfuncs compares the dynptr kfuncs of the kernel with the
// interpreter's: bpf_dynptr_from_skb (Linux 6.4), _from_xdp (6.4), _slice and
// _slice_rdwr (6.4), _adjust, _is_null, _is_rdonly, _size and _clone (6.5),
// and, as the verifier of package verifier dates them, _from_skb_meta,
// _memset, _copy and the four bpf_probe_read_*_dynptr kfuncs (6.18).
//
// Each case of dkCases is a recorder program (dynptr_kfunc_progs_test.go)
// that stores every result in map 0, together with the bytes the dynptrs
// cover and a dump of the packet read through a fresh dynptr. The kernel
// runs it with BPF_PROG_TEST_RUN; the interpreter runs the same instructions
// on the context that the run implies, with WithKernel of the running
// kernel, and the maps must agree, result by result.
//
// On every kernel the test also checks the release table: a program that
// calls a kfunc that the running kernel predates must be refused by the
// kernel's verifier and by the interpreter (ErrUnsupportedByKernel), and one
// that calls only kfuncs it has must be loaded by the kernel. The widths of
// the results follow the kernel's C types: bpf_dynptr_size returns a u32, the
// predicates a bool and the others an int, of which the upper bits are not
// compared.
//
// Run with: go test ./loadcheck -run TestOracleDynptrKfuncs
func TestOracleDynptrKfuncs(t *testing.T) {
	needDisposableMaps(t)
	kv, _ := RunningKernel()
	vmlinux, berr := btf.LoadFile(btf.KernelPath)
	for _, c := range dkCases() {
		t.Run(c.name, func(t *testing.T) {
			dkOracle(t, kv, c.built(), vmlinux, berr)
		})
	}
}

// kernelInsns replaces the extern indexes of the calls by BTF ids.
func (b dkBuilt) kernelInsns(ids map[string]int32) []ebpf.Instruction {
	out := slices.Clone(b.insns)
	for i := range out {
		if out[i].Op == ebpf.OpCall && out[i].Src == ebpf.CallKfunc {
			out[i].Imm = ids[b.names[out[i].Imm]]
		}
	}
	return out
}

// dkRefusal matches the logs of a kernel that does not offer the kfuncs to
// the program type, as opposed to one that rejects the program for another
// reason.
var dkRefusal = regexp.MustCompile(`calling kernel function .* is not allowed|kernel function .* unknown|unknown func|invalid func|function calls are not allowed`)

func dkOracle(t *testing.T, kv bpf.KernelVersion, b dkBuilt, vmlinux *btf.Spec, berr error) {
	t.Helper()
	since := b.since()
	lacks := !since.IsZero() && !kv.AtLeast(since)

	// The interpreter's gate follows the release table on every kernel.
	out, merr := b.model(kv)
	switch {
	case lacks && !errors.Is(merr, ebpf.ErrUnsupportedByKernel):
		t.Errorf("kernel %v predates %v: the interpreter answers %v, want ErrUnsupportedByKernel", kv, since, merr)
	case !lacks && merr != nil:
		t.Fatalf("the interpreter fails the program on %v: %v", kv, merr)
	}

	if berr != nil || vmlinux == nil {
		t.Skipf("the kernel has no vmlinux BTF to resolve kfuncs: %v", berr)
	}
	ids := make(map[string]int32, len(b.names))
	for _, n := range b.names {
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
		Type: b.typ, Name: "dkoracle", Instructions: b.kernelInsns(ids), Maps: b.mapSpecs(),
	}, WithLogLevel(1))
	if err != nil {
		t.Skipf("creating the maps: %v", err)
	}
	if prog == nil {
		switch {
		case lacks:
			t.Logf("kernel %v refuses the program, as the table says (since %v): %s", kv, since, lastLogLine(res.Log))
		case b.typ == progs.TypeRawTracepoint && dkRefusal.MatchString(res.Log):
			t.Skipf("the kernel does not offer the kfuncs to raw tracepoint programs: %s", lastLogLine(res.Log))
		default:
			t.Errorf("kernel %v refuses the program (table: since %v): %v\n%s", kv, since, res.Errno, res.Log)
		}
		return
	}
	t.Cleanup(func() { _ = prog.Close() })
	if lacks {
		t.Errorf("kernel %v predates %v but loads a program that calls %v", kv, since, b.names)
		return
	}

	opts := TestRunOptions{}
	if b.packet != nil {
		opts = TestRunOptions{Data: bytes.Clone(b.packet), DataOutSize: 2048, Repeat: 1}
	}
	if _, err := prog.TestRunWith(opts); err != nil {
		skipStackTestRun(t, err)
		t.Fatalf("kernel test run: %v", err)
	}

	kvalue := dynKernelMap(t, prog.maps[0], dkValue)
	kaux := dynKernelMap(t, prog.maps[1], dkAuxSize)
	for i, k := range b.kinds {
		got, want := dkSlot(out.value, i), dkSlot(kvalue, i)
		if k.norm(got) != k.norm(want) {
			t.Errorf("result %d (%s): interpreter %d (%#x), kernel %d (%#x)", i, b.labels[i], k.norm(got), got, k.norm(want), want)
		} else if got != want {
			t.Logf("result %d (%s): the upper bits differ, interpreter %#x, kernel %#x", i, b.labels[i], got, want)
		}
	}
	dkCompare(t, "local bytes", out.value[dkLocalOff:dkPktOff], kvalue[dkLocalOff:dkPktOff])
	dkCompare(t, "packet dump", out.value[dkPktOff:], kvalue[dkPktOff:])
	dkCompare(t, "aux map", out.aux, kaux)
}

func dkCompare(t *testing.T, what string, got, want []byte) {
	t.Helper()
	if !bytes.Equal(got, want) {
		t.Errorf("%s: interpreter %x, kernel %x", what, got, want)
	}
}
