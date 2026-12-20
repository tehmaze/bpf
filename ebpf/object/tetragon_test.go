package object

import (
	"debug/elf"
	"errors"
	"fmt"
	stdmaps "maps"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"text/tabwriter"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/internal/tetragonobj"
)

// funcSymbols counts the global and local functions outside ".text" that
// the symbol table of an object defines: the programs a loader must find.
func funcSymbols(t *testing.T, file string) int {
	t.Helper()
	f, err := elf.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	syms, err := f.Symbols()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, s := range syms {
		if elf.ST_TYPE(s.Info) != elf.STT_FUNC || int(s.Section) <= 0 || int(s.Section) >= len(f.Sections) {
			continue
		}
		sec := f.Sections[s.Section]
		if sec.Name == ".text" || sec.Flags&elf.SHF_EXECINSTR == 0 {
			continue
		}
		n++
	}
	return n
}

// categories are the Err kinds of a program, for the summary.
var categories = []struct {
	name string
	err  error
}{
	{"core", ErrCORE},
	{"kfunc", ErrKfunc},
	{"ksym", ErrKsym},
	{"kconfig", ErrKconfig},
	{"func", ErrUnresolvedFunc},
	{"reloc", ErrUnsupportedReloc},
	{"map", ErrUnsupportedMap},
	{"section", ErrUnknownSection},
}

type stats struct {
	progs, maps int
	kfuncs      int
	ksyms       int
	ptypes      map[string]int
	mtypes      map[string]int
	errs        map[string]int
}

func summarize(c *Collection, t *testing.T, name string) *stats {
	s := &stats{progs: len(c.Programs), maps: len(c.Maps), ptypes: map[string]int{}, mtypes: map[string]int{}, errs: map[string]int{}}
	for _, x := range c.Externs {
		switch x.Kind {
		case ebpf.ExternKfunc:
			s.kfuncs++
		case ebpf.ExternKsym:
			s.ksyms++
		}
	}
	for _, p := range c.Programs {
		s.ptypes[p.Type.String()]++
		if errors.Is(p.Err, ErrKfunc) || errors.Is(p.Err, ErrKsym) {
			t.Errorf("%s: program %q (section %q): %v", name, p.Name, p.Section, p.Err)
		}
		for _, cat := range categories {
			if errors.Is(p.Err, cat.err) {
				s.errs[cat.name]++
			}
		}
		if p.Err != nil && (errors.Is(p.Err, ErrUnsupportedReloc) || errors.Is(p.Err, ErrUnsupportedMap)) {
			t.Errorf("%s: program %q (section %q): %v", name, p.Name, p.Section, p.Err)
		}
	}
	for _, m := range c.Maps {
		s.mtypes[m.Type.String()]++
		if m.Err != nil && errors.Is(m.Err, ErrUnsupportedMap) {
			t.Errorf("%s: map %q: %v", name, m.Name, m.Err)
		}
	}
	return s
}

func counts(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s=%d", k, m[k])
	}
	return strings.Join(parts, " ")
}

// TestTetragonObjects reads every BPF object of the pinned Tetragon release
// (see internal/tetragonobj; opt-in), with and without the 6.12 kernel BTF
// as CO-RE target, and checks that every program is found and that none
// hits a relocation or map shape the reader does not handle.
func TestTetragonObjects(t *testing.T) {
	tetragonobj.Require(t)
	dir := tetragonobj.Dir(t)
	files, err := filepath.Glob(filepath.Join(dir, "bpf_*.o"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no objects in %s: %v", dir, err)
	}
	slices.Sort(files)

	target := tetragonobj.KernelBTF(t, "6.12")
	if target == nil {
		t.Log("no 6.12 kernel BTF in the loadcheck cache; CO-RE is not resolved")
	}

	// Tetragon links cel_expr_0..7 in at load time; stub bodies stand in.
	stubs := map[string][]ebpf.Instruction{}
	for i := range 8 {
		stubs[fmt.Sprintf("cel_expr_%d", i)] = []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}
	}
	var unresolved, celPrograms, okStubbed int

	var rows []string
	var total, totalCoreWith, totalCoreAfter, totalKfuncs, totalKsyms, okWithout, okWith int
	for _, file := range files {
		name := filepath.Base(file)
		c, err := LoadFile(file)
		if err != nil {
			t.Errorf("%s: LoadFile: %v", name, err)
			continue
		}
		s := summarize(c, t, name)
		if want := funcSymbols(t, file); want != len(c.Programs) {
			t.Errorf("%s: %d functions outside .text in the symbol table, %d programs found", name, want, len(c.Programs))
		}

		// Without the functions, a program that calls cel_expr_* names it.
		for _, p := range c.Programs {
			if !errors.Is(p.Err, ErrUnresolvedFunc) {
				continue
			}
			unresolved++
			if !strings.Contains(p.Err.Error(), `"cel_expr_`) {
				t.Errorf("%s: program %q: %v does not name a cel_expr function", name, p.Name, p.Err)
			}
		}
		if target != nil {
			cf, err := LoadFile(file, WithTargetBTF(target), WithFuncs(stubs))
			if err != nil {
				t.Errorf("%s: LoadFile with funcs: %v", name, err)
			} else {
				for _, p := range cf.Programs {
					if p.Err != nil {
						t.Errorf("%s: program %q with funcs and target BTF: %v", name, p.Name, p.Err)
						continue
					}
					okStubbed++
					for _, s := range p.Subprograms {
						if strings.HasPrefix(s, "cel_expr_") {
							celPrograms++
							break
						}
					}
				}
			}
		}

		after := "-"
		if target != nil {
			ct, err := LoadFile(file, WithTargetBTF(target))
			if err != nil {
				t.Errorf("%s: LoadFile with target BTF: %v", name, err)
			} else {
				n := 0
				for _, p := range ct.Programs {
					if errors.Is(p.Err, ErrCORE) {
						n++
					}
				}
				for _, p := range ct.Programs {
					if p.Err == nil {
						okWith++
					}
				}
				after = fmt.Sprint(n)
				totalCoreAfter += n
			}
		}
		total += s.progs
		for _, p := range c.Programs {
			if p.Err == nil {
				okWithout++
			}
		}
		totalKfuncs += s.kfuncs
		totalKsyms += s.ksyms
		totalCoreWith += s.errs["core"]
		rows = append(rows, fmt.Sprintf("%s\t%d\t%s\t%d\t%s\t%d\t%d\t%s\t%s", name, s.progs, counts(s.ptypes), s.maps, counts(s.mtypes), s.kfuncs, s.ksyms, counts(s.errs), after))
	}

	var sb strings.Builder
	w := tabwriter.NewWriter(&sb, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "object\tprogs\tprogram types\tmaps\tmap types\tkfuncs\tksyms\tprogram errors\tcore with target")
	for _, r := range rows {
		_, _ = fmt.Fprintln(w, r)
	}
	_ = w.Flush()
	t.Logf("%s:%s@%s, %d objects\n%s", tetragonobj.Repo, tetragonobj.Tag, tetragonobj.Index, len(files), sb.String())
	t.Logf("%d kfunc externs and %d ksym externs, summed over the objects", totalKfuncs, totalKsyms)
	t.Logf("%d programs without an Err: %d without a target, %d with the 6.12 kernel BTF as target", total, okWithout, okWith)
	t.Logf("%d programs with ErrUnresolvedFunc; with cel_expr_* stubs and the target BTF %d programs without an Err, %d of them linking a stub", unresolved, okStubbed, celPrograms)
	if unresolved == 0 {
		t.Error("no program carries ErrUnresolvedFunc")
	}
	if target != nil && okStubbed != total {
		t.Errorf("%d of %d programs without an Err with the cel_expr_* stubs and the target BTF", okStubbed, total)
	}
	t.Logf("%d programs, %d with ErrCORE without a target, %d with the 6.12 kernel BTF as target", total, totalCoreWith, totalCoreAfter)
}

// Causes that stop a Tetragon program from being constructed, which belong
// to other packages. A cause is the key of the failure after classify; the
// test fails for any program whose failure is not listed, so that a
// regression is caught and the list shrinks as the packages gain the feature.
var tetragonGaps = map[string]string{}

var (
	reMapType = regexp.MustCompile(`(?:not implemented: |map type )(?:not implemented: )?(\w+)`)
	reHelper  = regexp.MustCompile(`unknown helper: helper (-?\d+)`)
	reKfunc   = regexp.MustCompile(`unknown kfunc: (\S+)`)
	reKsym    = regexp.MustCompile(`unresolved ksym: (\S+)`)
)

// classify names the cause of err, such as "map type stack_trace" or
// "helper 27 (bpf_get_stack)".
func classify(err error) string {
	s := err.Error()
	switch {
	case reMapType.MatchString(s):
		return "map type " + reMapType.FindStringSubmatch(s)[1]
	case reHelper.MatchString(s):
		var id int32
		_, _ = fmt.Sscan(reHelper.FindStringSubmatch(s)[1], &id)
		name, _ := ebpf.HelperName(id)
		return fmt.Sprintf("helper %d (%s)", id, name)
	case reKfunc.MatchString(s):
		return "kfunc " + reKfunc.FindStringSubmatch(s)[1]
	case reKsym.MatchString(s):
		return "ksym " + reKsym.FindStringSubmatch(s)[1]
	}
	return "other: " + s
}

// causesOf returns the distinct causes in a joined error, one per line.
func causesOf(err error) []string {
	seen := map[string]bool{}
	var out []string
	var walk func(error)
	walk = func(err error) {
		if j, ok := err.(interface{ Unwrap() []error }); ok {
			for _, e := range j.Unwrap() {
				walk(e)
			}
			return
		}
		if err == nil {
			return
		}
		if c := classify(err); !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	walk(err)
	return out
}

// TestTetragonVMs makes a VM of every program of the objects, with the
// kfuncs of [ebpf.DefaultKfuncs], an address for every ksym and stubs for
// the cel_expr_* functions, and checks that each failure is a known gap.
func TestTetragonVMs(t *testing.T) {
	tetragonobj.Require(t)
	dir := tetragonobj.Dir(t)
	files, _ := filepath.Glob(filepath.Join(dir, "bpf_*.o"))
	slices.Sort(files)
	target := tetragonobj.KernelBTF(t, "6.12")
	if target == nil {
		t.Skip("no 6.12 kernel BTF in the loadcheck cache")
	}
	stubs := map[string][]ebpf.Instruction{}
	for i := range 8 {
		stubs[fmt.Sprintf("cel_expr_%d", i)] = []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}
	}
	kernel := ctx.NewKernel(target)
	kernel.PerCPU(2)
	var total, ok int
	failed := map[string][]string{} // cause to programs
	slots := map[string][]string{}  // cause of a program array slot to objects
	hidden := map[string][]string{} // causes behind a map that cannot be made
	for _, file := range files {
		name := filepath.Base(file)
		c, err := LoadFile(file, WithTargetBTF(target), WithFuncs(stubs))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		ksyms, err := c.KernelKsyms(kernel)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		opts := []ebpf.Option{ebpf.WithKfuncs(ebpf.DefaultKfuncs()), ksyms}
		_, mapErrs := c.newMaps(opts)
		for i, err := range mapErrs {
			for _, cause := range causesOf(err) {
				if errors.Is(err, ErrUnsupportedMap) && strings.HasPrefix(cause, "map type") {
					continue // reported by the programs that use the map
				}
				slots[cause] = append(slots[cause], name+":"+c.Maps[i].Name)
			}
		}
		for _, p := range c.Programs {
			total++
			if _, err := c.NewVM(p.Name, opts...); err != nil {
				for _, cause := range causesOf(err) {
					failed[cause] = append(failed[cause], name+":"+p.Name)
				}
				// A map that cannot be made hides what comes after it:
				// construct the program over placeholder maps to see.
				ms, _ := c.newMaps(opts)
				for i := range ms {
					if ms[i] == nil {
						ms[i] = maps.NewHash(4, 4, 1)
					}
				}
				if _, err := ebpf.New(p.Instructions, append(c.options(p, ms), opts...)...); err != nil {
					for _, cause := range causesOf(err) {
						hidden[cause] = append(hidden[cause], name+":"+p.Name)
					}
				}
				continue
			}
			ok++
		}
	}
	t.Logf("%d of %d programs construct", ok, total)
	report := func(title string, m map[string][]string) {
		for _, cause := range slices.Sorted(stdmaps.Keys(m)) {
			ps := m[cause]
			why, isGap := tetragonGaps[cause]
			if isGap {
				t.Logf("%s: %d x %s: %s (e.g. %s)", title, len(ps), cause, why, ps[0])
			} else {
				t.Errorf("%s: %d x %s (e.g. %s): not a known gap", title, len(ps), cause, ps[0])
			}
		}
	}
	report("programs", failed)
	report("program array slots", slots)
	report("behind a map gap", hidden)
}
