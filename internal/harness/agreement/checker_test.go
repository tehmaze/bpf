package agreement_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/verifier"
)

// TestCheckerAgreement gives the programs of [TestAgreement] to ebpf.New with
// a verifier attached. ebpf.New knows less about a program than
// verifier.Verify is told in TestAgreement: its maps have no names and no BTF,
// and there is no func_info, attach type or load flag. A program it calls
// verified must still be one that verifier.Verify does not reject and that the
// kernel accepts; what it cannot tell it has to leave unverified.
func TestCheckerAgreement(t *testing.T) {
	oracle := filepath.Join(verifierDir, "testdata", "oracle")
	ks, rows, err := readVerdicts(filepath.Join(oracle, "verdicts.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	byCase := map[[2]string][]verdict{}
	for _, r := range rows {
		byCase[[2]string{r.Suite, r.Case}] = r.Cells
	}
	gaps, err := readGaps(filepath.Join(oracle, "known_gaps.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	list, err := clangPrograms(filepath.Join(verifierDir, "..", "testdata", "clang"))
	if err != nil {
		t.Fatal(err)
	}
	if dir := os.Getenv("BPF_SELFTESTS_DIR"); dir == "" || testing.Short() {
		t.Log("judging the clang suite only: BPF_SELFTESTS_DIR is not set, or short mode")
	} else {
		st, err := selftestPrograms(dir)
		if err != nil {
			t.Fatal(err)
		}
		list = append(list, st...)
	}

	var (
		mu     sync.Mutex
		wg     sync.WaitGroup
		bad    []string
		counts = map[string]int{}
	)
	jobs := make(chan program)
	for range runtime.GOMAXPROCS(0) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range jobs {
				built, why := buildMaps(p)
				for i, k := range byCase[[2]string{p.Suite, p.Case}] {
					if !k.conclusive() {
						continue
					}
					result, msg := "maps not built: "+why, ""
					if why == "" {
						result, msg = checkNew(p, built, ks.Versions[i], k,
							gaps[gapKey{p.Suite, p.Case, ks.Releases[i]}] == catUnsound)
					}
					mu.Lock()
					counts[result]++
					if msg != "" {
						bad = append(bad, fmt.Sprintf("%s %s on %s: %s", p.Suite, p.Case, ks.Releases[i], msg))
					}
					mu.Unlock()
				}
			}
		}()
	}
	for _, p := range list {
		jobs <- p
	}
	close(jobs)
	wg.Wait()

	for _, result := range slices.Sorted(keys(counts)) {
		t.Logf("%6d cells %s", counts[result], result)
	}
	slices.Sort(bad)
	if len(bad) > 0 {
		t.Errorf("%d cells are called verified and should not be (first %d):\n%s",
			len(bad), min(len(bad), maxReported), strings.Join(bad[:min(len(bad), maxReported)], "\n"))
	}
}

func keys(m map[string]int) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// recorder is a Checker that notes that ebpf.New got as far as asking it.
type recorder struct {
	verifier.Checker
	asked bool
}

func (r *recorder) Verify(insns []ebpf.Instruction, in ebpf.VerifyInput) (ebpf.VerifyOutput, error) {
	r.asked = true
	return r.Checker.Verify(insns, in)
}

// checkNew creates a VM for p on release v and says what came of it, with a
// message when the program is called verified and should not be. knownGap
// marks a cell where verifier.Verify itself is recorded to be wrong.
func checkNew(p program, built []maps.Map, v bpf.KernelVersion, k verdict, knownGap bool) (result, msg string) {
	externs := slices.Clone(p.Prog.Externs)
	for i := range externs {
		// A kfunc that the VM lacks would end ebpf.New before it asks the
		// verifier.
		externs[i].Weak = true
	}
	rec := &recorder{Checker: verifier.Checker{GPL: p.Prog.GPL, Options: []verifier.Option{verifier.WithKernelBTF(kernelSpec(v))}}}
	vm, err := ebpf.New(p.Prog.Instructions, ebpf.WithProgramType(p.Prog.Type), ebpf.WithKernel(v),
		ebpf.WithMaps(built...), ebpf.WithExterns(externs), ebpf.WithVerifier(rec))
	switch {
	case err != nil && !rec.asked:
		return "refused before the verifier", ""
	case err != nil:
		return "refused by the verifier", ""
	case vm.Unverified() != nil:
		return "unverified", ""
	}
	switch why := verdictOf(p.Prog, v); {
	case knownGap && k.Rejected:
		return "verified, a known gap of verifier.Verify", ""
	case k.Accepted && why == "":
		return "verified", ""
	case dropsMapFlags(p, built):
		return "verified, but package maps drops a map's read-only or write-only flag", ""
	case !told(p.Prog, v):
		return "verified, for a program whose global functions or load flags ebpf.New cannot be told", ""
	case k.Rejected:
		return "wrongly verified", "verified, but the kernel refuses it: " + k.Kind
	default:
		return "wrongly verified", "verified, but verifier.Verify refuses it: " + why
	}
}

// verdictOf returns why verifier.Verify rejects p on release v, and "" when it
// accepts p or does not judge it.
func verdictOf(p *verifier.Program, v bpf.KernelVersion) string {
	if o := guarded(p, v); o.Err != nil && !errors.Is(o.Err, verifier.ErrNotImplemented) {
		return clipMsg(o.Err.Error())
	}
	return ""
}

// told reports whether ebpf.New is told all that the verdict on p rests on. It
// takes the instructions alone: without func_info every subprogram is a static
// one, which the kernel checks at each call and not on its own, and there is
// no option for the load flags. When verifier.Verify accepts p without them as
// well, ebpf.New is right about the program that it was given.
func told(p *verifier.Program, v bpf.KernelVersion) bool {
	if p.FuncInfo == nil && p.Flags == 0 {
		return true
	}
	bare := *p
	bare.BTF, bare.FuncInfo, bare.Flags = nil, nil, 0
	o := guarded(&bare, v)
	return o.Err != nil
}

// mapAccessFlags are BPF_F_RDONLY_PROG and BPF_F_WRONLY_PROG.
const mapAccessFlags = 1<<7 | 1<<8

// dropsMapFlags reports whether a map of p has an access flag that the map
// built for it does not show.
func dropsMapFlags(p program, built []maps.Map) bool {
	for i, m := range built {
		var flags uint32
		if f, ok := m.(interface{ Flags() uint32 }); ok {
			flags = f.Flags()
		}
		if p.Prog.Maps[i].Flags&^flags&mapAccessFlags != 0 {
			return true
		}
	}
	return false
}

// buildMaps creates the maps of p as a user of package maps would, with the
// fields of their values that the package can describe. It never substitutes
// one kind of map for another: why says what could not be built.
func buildMaps(p program) (built []maps.Map, why string) {
	for i := range p.Prog.Maps {
		var f valueFields
		if i < len(p.Values) {
			f = p.Values[i]
		}
		m, why := buildMap(&p.Prog.Maps[i], f)
		if why != "" {
			return nil, why
		}
		built = append(built, m)
	}
	return built, ""
}

func buildMap(s *verifier.MapSpec, f valueFields) (maps.Map, string) {
	if s.Type == maps.TypeInsnArray {
		return maps.NewInsnArray(s.JumpTable...), ""
	}
	if f.Other != "" {
		return nil, "a value with a " + f.Other
	}
	spec := mapsSpec(s, f)
	if s.Inner != nil {
		if f.Inner != nil && f.Inner.Other != "" {
			return nil, "a value with a " + f.Inner.Other
		}
		var in valueFields
		if f.Inner != nil {
			in = *f.Inner
		}
		inner := mapsSpec(s.Inner, in)
		spec.Inner = &inner
	}
	if uint64(spec.ValueSize)*uint64(spec.MaxEntries) > 64<<20 {
		return nil, "a map of more than 64 MiB"
	}
	m, err := maps.New(spec)
	switch {
	case errors.Is(err, maps.ErrUnsupportedType):
		return nil, "type " + s.Type.String()
	case err != nil:
		return nil, "a spec that maps.New refuses"
	}
	return m, ""
}

func mapsSpec(s *verifier.MapSpec, f valueFields) maps.Spec {
	return maps.Spec{
		Type: s.Type, KeySize: s.KeySize, ValueSize: s.ValueSize, MaxEntries: s.MaxEntries, Flags: s.Flags,
		HasSpinLock: s.HasSpinLock, SpinLockOff: s.SpinLockOff, HasTimer: f.HasTimer, TimerOff: f.TimerOff, Kptrs: f.Kptrs,
	}
}
