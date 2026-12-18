package seccomp

import (
	"encoding/binary"
	"runtime"
	"runtime/debug"
	"sync"
	"testing"
	"time"

	"github.com/tehmaze/bpf/cbpf"
)

// memRun is what one measured call used.
type memRun struct {
	steps  int    // steps the engine ran
	engine int    // peak bytes of symbolic state the engine counted
	total  uint64 // bytes allocated over the call (TotalAlloc delta)
	heap   uint64 // most live heap above the start (HeapInuse, sampled)
	err    error
}

// measure runs f, which returns the engine's peak count, and reports what the
// Go runtime saw. The collector runs often, so HeapInuse follows the live
// heap closely.
func measure(f func() (steps, peak int, err error)) memRun {
	old := debug.SetGCPercent(10)
	defer debug.SetGCPercent(old)
	runtime.GC()
	var before, now runtime.MemStats
	runtime.ReadMemStats(&before)

	var (
		mu   sync.Mutex
		peak uint64
		stop = make(chan struct{})
		done = make(chan struct{})
	)
	go func() {
		defer close(done)
		var m runtime.MemStats
		for {
			runtime.ReadMemStats(&m)
			mu.Lock()
			peak = max(peak, m.HeapInuse)
			mu.Unlock()
			select {
			case <-stop:
				return
			case <-time.After(200 * time.Microsecond):
			}
		}
	}()
	steps, engine, err := f()
	close(stop)
	<-done
	runtime.ReadMemStats(&now)
	mu.Lock()
	defer mu.Unlock()
	return memRun{steps: steps, engine: engine, total: now.TotalAlloc - before.TotalAlloc, heap: peak - min(peak, before.HeapInuse), err: err}
}

func measureDecompile(prog []cbpf.RawInstruction, cfg decompileConfig) memRun {
	return measure(func() (int, int, error) {
		_, c, err := decompile(prog, cfg)
		return c.steps, c.peak, err
	})
}

func measureEquivalent(prog []cbpf.RawInstruction, cfg decompileConfig) memRun {
	return measure(func() (int, int, error) {
		_, _, c, err := equivalent(prog, prog, cfg)
		return c.steps, c.peak, err
	})
}

// memoryFilters are the filters whose allocation is measured: the three
// adversarial shapes, which run until a limit stops them, and the largest
// real filters.
func memoryFilters(t testing.TB) (names []string, progs [][]cbpf.RawInstruction) {
	t.Helper()
	add := func(name string, prog []cbpf.RawInstruction) {
		names = append(names, name)
		progs = append(progs, prog)
	}
	add("diamond 200", diamondFilter(200))
	add("split 40", splitFilter(40))
	add("amplify 1000+30 split", amplifyFilter(1000, 30, splitFilter))
	docker, err := ParseDocker(loadDocker(t), DockerOptions{Arch: ArchX86_64, Caps: DockerDefaultCapabilities()})
	if err != nil {
		t.Fatal(err)
	}
	dprog, err := docker.CompileWith(CompileOptions{ByteOrder: binary.LittleEndian, Multiplexed: MultiplexLibseccomp})
	if err != nil {
		t.Fatal(err)
	}
	add("docker default", dprog)
	add("libseccomp optimized", loadBin(t, "optimized"))
	_, stacks := fixtureStacks(t)
	var largest []cbpf.RawInstruction
	for _, s := range stacks {
		for _, p := range s {
			if len(p) > len(largest) {
				largest = p
			}
		}
	}
	add("systemd largest", largest)
	return names, progs
}

// TestDecompileMemoryTracksAllocation compares the engine's count with what
// the Go runtime allocated, at a limit low enough that the adversarial
// filters reach it. The bounds are loose on purpose; they pin the order of
// magnitude documented at [DecompileMemory], not an exact figure.
func TestDecompileMemoryTracksAllocation(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation")
	}
	if testing.Short() {
		t.Skip("measures with the collector running often")
	}
	names, progs := memoryFilters(t)
	for _, limit := range []int{1 << 20, 1 << 24} {
		for i, prog := range progs {
			cfg := newDecompileConfig([]DecompileOption{DecompileMemory(limit), DecompileBudget(1 << 18)})
			for _, what := range []string{"Decompile", "Equivalent"} {
				var r memRun
				if what == "Decompile" {
					r = measureDecompile(prog, cfg)
				} else {
					r = measureEquivalent(prog, cfg)
				}
				t.Logf("limit %8d %-22s %-10s steps %8d engine %8d B  alloc %10d B (%6.0f B/step)  live heap %9d B (%5.2fx limit)  error %v",
					limit, names[i], what, r.steps, r.engine, r.total, float64(r.total)/float64(max(r.steps, 1)), r.heap, float64(r.heap)/float64(limit), r.err != nil)
				if r.engine > limit+dstateBytes*4096 {
					t.Errorf("%s %s: engine count %d is far above the limit %d", names[i], what, r.engine, limit)
				}
				// The live heap follows the limit: a fixed allowance for the
				// runtime and the test, plus a multiple of the limit.
				if bound := uint64(8<<20 + memLiveFactor*limit); r.heap > bound {
					t.Errorf("%s %s: live heap %d B above the start, bound %d B", names[i], what, r.heap, bound)
				}
				// Allocation over the whole call follows the steps, not the
				// limit: most of it is garbage the collector reclaims.
				if bound := uint64(8<<20 + memAllocPerStep*r.steps); r.total > bound {
					t.Errorf("%s %s: allocated %d B in %d steps, bound %d B", names[i], what, r.total, r.steps, bound)
				}
			}
		}
	}
}

// The bounds of TestDecompileMemoryTracksAllocation. The measurements are
// about 2.5 times the limit of live heap and 2 KiB of allocation per step.
const (
	memLiveFactor   = 6
	memAllocPerStep = 8 << 10
)
