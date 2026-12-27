package verifier

import (
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"slices"
	"sync"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/internal/loopgen"
)

// runMaps builds real maps to the specs of testMaps.
func runMaps() []maps.Map {
	hash := maps.NewHash(4, 8, 8)
	_ = hash.Update([]byte{0, 0, 0, 0}, make([]byte, 8), maps.UpdateAny)
	ring, err := maps.NewRingBuf(4096)
	if err != nil {
		panic(err)
	}
	return []maps.Map{
		maps.NewArray(16, 4),
		hash,
		maps.NewArray(8, 1),
		ring,
		maps.NewProgArray(4),
		maps.NewArray(8, 1),
	}
}

// checkRun verifies the program in raw, and when the walk accepts it runs it
// on the interpreter with ctx and fails if the run touches memory outside its
// bounds.
func checkRun(t testing.TB, raw, ctx []byte) bool {
	insns, err := ebpf.Decode(raw, binary.LittleEndian)
	if err != nil || len(insns) == 0 || len(insns) > 512 {
		return false
	}
	p := callbackFuncs(&Program{Instructions: insns, Type: progs.TypeSocketFilter, Maps: testMaps(), GPL: true, Externs: testExterns})
	if _, err := Verify(p, WithComplexityLimit(20000)); err != nil {
		return false
	}
	return runAccepted(t, insns, ctx)
}

// noisyHelpers are the default helpers, except that bpf_skb_load_bytes fills
// its buffer with bytes that are not zero. With zeros, a walk that takes the
// bytes from before the call for known would go unnoticed.
var noisyHelpers = sync.OnceValue(func() *ebpf.HelperSet {
	h := ebpf.DefaultHelpers()
	h.Register(ebpf.HelperSkbLoadBytes, func(c *ebpf.Call) (uint64, error) {
		buf, err := c.WritableBytes(c.R3, uint64(uint32(c.R4)))
		for i := range buf {
			buf[i] = byte(0xa5 + i)
		}
		return 0, err
	})
	return h
})

// runAccepted runs a program that the walk accepted on the interpreter with
// ctx, and fails if the run touches memory outside its bounds.
func runAccepted(t testing.TB, insns []ebpf.Instruction, ctx []byte) bool {
	vm, err := ebpf.New(insns, ebpf.WithMaps(runMaps()...), ebpf.WithInstructionLimit(100000),
		ebpf.WithExterns(testExterns), ebpf.WithHelpers(noisyHelpers()))
	if err != nil {
		return false
	}
	buf := make([]byte, skbSize)
	copy(buf, ctx)
	_, err = vm.RunRaw(buf, nil)
	if errors.Is(err, bpf.ErrOutOfBounds) {
		t.Fatalf("accepted program faulted: %v\n%v", err, insns)
	}
	return true
}

func acceptedCorpus(t testing.TB) [][]byte {
	var out [][]byte
	for _, c := range slices.Concat(walkCases, callbackCases, kfuncCases, batch2Cases, dynptrCases, ldAbsCases) {
		if c.want != "" || c.noRun || c.typ != 0 || len(c.opts) > 0 || c.flags != 0 {
			continue
		}
		raw, err := ebpf.Encode(build(t, c.prog), binary.LittleEndian)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, raw)
	}
	return out
}

// TestAcceptedNeverFaults runs the accepted test programs on random contexts.
func TestAcceptedNeverFaults(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	ran := 0
	for _, raw := range acceptedCorpus(t) {
		for range 20 {
			ctx := make([]byte, skbSize)
			for i := range ctx {
				ctx[i] = byte(rng.Uint32())
			}
			if checkRun(t, raw, ctx) {
				ran++
			}
		}
	}
	if ran == 0 {
		t.Fatal("no program ran")
	}
}

// TestRandomProgramsNeverFault runs the random programs that the walk accepts.
func TestRandomProgramsNeverFault(t *testing.T) {
	for _, g := range []struct {
		name    string
		program func(*rand.Rand) func(*ebpf.Assembler)
		kernels []bpf.KernelVersion
	}{{"forward", pruneProgram, pruneKernels}, {"loops", loopgen.Program, loopKernels}} {
		t.Run(g.name, func(t *testing.T) {
			ran := 0
			for seed := range uint64(pruneSeeds) {
				rng := rand.New(rand.NewPCG(seed, 1))
				insns := build(t, g.program(rng))
				kernel := g.kernels[seed%uint64(len(g.kernels))]
				p := callbackFuncs(&Program{Instructions: insns, Type: progs.TypeSocketFilter, Maps: testMaps(), GPL: true})
				if _, err := Verify(p, WithKernel(kernel), WithComplexityLimit(20_000)); err != nil {
					continue
				}
				for range 8 {
					ctx := make([]byte, 4)
					binary.LittleEndian.PutUint32(ctx, rng.Uint32()>>(4*rng.IntN(8)))
					if runAccepted(t, insns, ctx) {
						ran++
					}
				}
			}
			if ran == 0 {
				t.Fatal("no program ran")
			}
			t.Logf("%d runs", ran)
		})
	}
}

// FuzzAcceptedNeverFaults mutates the accepted test programs and checks that
// every program the walk accepts runs without a memory fault.
func FuzzAcceptedNeverFaults(f *testing.F) {
	for _, raw := range acceptedCorpus(f) {
		f.Add(raw, []byte{1, 2, 3, 4, 5, 6, 7, 8})
		f.Add(raw, make([]byte, skbSize))
	}
	f.Fuzz(func(t *testing.T, raw, ctx []byte) {
		checkRun(t, raw, ctx)
	})
}
