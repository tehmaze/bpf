//go:build linux

package loadcheck_test

// TestLoopRandom compares ebpf/verifier with the running kernel on the random
// loop programs of package loopgen. A program that the package accepts and the
// kernel refuses fails the test. It loads programs, so it runs only in a
// disposable guest. LOOP_RANDOM_ACCEPTS and LOOP_RANDOM_SEED make a longer or
// another run of it.

import (
	"errors"
	"math/rand/v2"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
	"github.com/tehmaze/bpf/internal/harness/loadcheck"
	"github.com/tehmaze/bpf/internal/loopgen"
)

// loopRandomResult is what both verifiers said about the program of one seed.
type loopRandomResult struct {
	nested  bool
	ours    string // accepted, refused or unverified
	kernel  kernelClass
	message string // the last line of the kernel log that is not a count
	err     error
}

func loopRandom(seed uint64, kv bpf.KernelVersion) (res loopRandomResult) {
	var a ebpf.Assembler
	loopgen.Program(rand.New(rand.NewPCG(seed, 0)))(&a)
	insns, err := a.Assemble()
	if err != nil {
		res.err = err
		return res
	}
	return loopJudge(insns, kv)
}

// loopJudge asks both verifiers about a program of loopgen.
func loopJudge(insns []ebpf.Instruction, kv bpf.KernelVersion) (res loopRandomResult) {
	// The functions are the main program and, by slot, the callbacks.
	starts := map[uint32]bool{}
	var loads []uint32
	var pc uint32
	for _, in := range insns {
		if in.Op == ebpf.OpLdImm64 && in.Src == ebpf.PseudoFunc {
			starts[uint32(int32(pc)+1+in.Imm)] = true
			loads = append(loads, pc)
		}
		pc += uint32(in.Slots())
	}
	names := []string{"main"}
	offs := []uint32{0}
	for at := range pc {
		if starts[at] {
			names = append(names, "cb"+strconv.Itoa(len(offs)))
			offs = append(offs, at)
		}
	}
	// A callback that calls bpf_loop loads the address of a function.
	res.nested = len(offs) > 1 && slices.ContainsFunc(loads, func(at uint32) bool { return at >= offs[1] })
	blob, ids := loadcheck.BTFSubprogFuncs(names...)
	spec, err := btf.Parse(blob)
	if err != nil {
		res.err = err
		return res
	}
	p := &verifier.Program{
		Instructions: insns, Type: progs.TypeSocketFilter, GPL: true, BTF: spec,
		Maps: []verifier.MapSpec{
			{Name: "arr", Type: maps.TypeArray, KeySize: 4, ValueSize: 16, MaxEntries: 4},
			{Name: "hash", Type: maps.TypeHash, KeySize: 4, ValueSize: 8, MaxEntries: 8},
			{Name: "ro", Type: maps.TypeArray, KeySize: 4, ValueSize: loopgen.MapValueSize, MaxEntries: 1, Flags: 0x80},
		},
	}
	var fi []loadcheck.FuncInfo
	for i, off := range offs {
		p.FuncInfo = append(p.FuncInfo, btf.FuncInfo{InsnOff: off, TypeID: ids[i]})
		fi = append(fi, loadcheck.FuncInfo{InsnOff: off, TypeID: ids[i]})
	}
	_, err = verifier.Verify(p, verifier.WithKernel(kv), verifier.WithComplexityLimit(100_000))
	switch {
	case errors.Is(err, verifier.ErrNotImplemented):
		res.ours = "unverified"
	case err != nil:
		res.ours = "refused"
	default:
		res.ours = "accepted"
	}

	var ms []loadcheck.MapSpec
	for _, m := range p.Maps {
		ms = append(ms, loadcheck.MapSpec{Name: m.Name, Type: m.Type, KeySize: m.KeySize, ValueSize: m.ValueSize, MaxEntries: m.MaxEntries, Flags: m.Flags})
	}
	r, err := loadcheck.LoadEBPF(loadcheck.ProgramSpec{
		Type: loadcheck.ProgSocketFilter, Name: "loop_random", License: "GPL",
		Instructions: insns, Maps: ms, FuncInfo: fi, BTF: blob,
	}, loadcheck.WithLogLevel(1), loadcheck.WithLogBuffer(1<<16, 1<<24))
	switch {
	case err != nil:
		res.err = err
	case r.Loaded:
		res.kernel = kAccept
	case reSize.MatchString(r.Log):
		res.kernel = kSize
	default:
		res.kernel, res.message = kSafety, lastError(r.Log)
	}
	return res
}

// TestLoopRandom loads the programs of the seeds from LOOP_RANDOM_SEED on
// until the package has accepted LOOP_RANDOM_ACCEPTS of them.
func TestLoopRandom(t *testing.T) {
	if os.Getenv("LOADCHECK_DISPOSABLE_KERNEL") != "1" {
		t.Skip("kernel loads run only in a disposable kernel: set LOADCHECK_DISPOSABLE_KERNEL=1 (bpf-loadcheck run does)")
	}
	if err := loadcheck.AvailableEBPF(); err != nil {
		t.Skipf("eBPF is not available here: %v", err)
	}
	kv, rel := loadcheck.RunningKernel()
	if !kv.AtLeast(bpf.KernelVersion{Major: 6, Minor: 12}) {
		t.Skipf("the comparison starts at Linux 6.12, not %s", rel)
	}
	number := func(name string, def uint64) uint64 {
		if v, err := strconv.ParseUint(os.Getenv(name), 10, 64); err == nil {
			return v
		}
		return def
	}
	want := int(number("LOOP_RANDOM_ACCEPTS", 500))
	seed := number("LOOP_RANDOM_SEED", 0)

	count := map[string]int{}
	accepted, programs, shown := 0, 0, 0
	results := make([]loopRandomResult, 256)
	for accepted < want {
		var wg sync.WaitGroup
		next := make(chan int)
		for range runtime.GOMAXPROCS(0) {
			wg.Go(func() {
				for i := range next {
					results[i] = loopRandom(seed+uint64(i), kv)
				}
			})
		}
		for i := range results {
			next <- i
		}
		close(next)
		wg.Wait()
		for i, r := range results {
			if accepted == want {
				break
			}
			s := seed + uint64(i)
			if r.err != nil {
				t.Fatalf("seed %d: %v", s, r.err)
			}
			programs++
			nested := ""
			if r.nested {
				nested = " nested"
			}
			count[r.ours+"/kernel "+string(r.kernel)+nested]++
			if r.ours != "accepted" {
				continue
			}
			accepted++
			if r.kernel != kAccept {
				count["wrong accept: "+r.message]++
				if shown++; shown <= 40 {
					t.Logf("seed %d%s: kernel %s: %s", s, nested, r.kernel, r.message)
				}
				t.Fail()
			}
		}
		seed += uint64(len(results))
	}
	t.Logf("Linux %s: %d programs, %d accepted", rel, programs, accepted)
	for k, n := range count {
		t.Logf("%6d %s", n, k)
	}
}

// lastError is the line of a kernel log that says why it refused.
func lastError(log string) string {
	lines := strings.Split(strings.TrimRight(log, "\n"), "\n")
	for len(lines) > 1 && (lines[len(lines)-1] == "" || strings.HasPrefix(lines[len(lines)-1], "processed ") || strings.HasPrefix(lines[len(lines)-1], "verification time")) {
		lines = lines[:len(lines)-1]
	}
	return lines[len(lines)-1]
}
