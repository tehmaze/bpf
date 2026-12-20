package object

import (
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	stdmaps "maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"text/tabwriter"
	"time"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/object/internal/ociimage"
)

// Tetragon's eBPF objects are GPL-licensed. This test fetches them at run
// time from the public release image and reads them in place; nothing
// derived from them is committed, and they are never loaded into a kernel.
//
// It is opt-in: set BPF_TETRAGON_OBJECTS=1 to run it. The first run
// downloads the image layers (a few hundred MB) and keeps the extracted
// objects in os.UserCacheDir()/bpf-tetragon/<digest>/, so later runs are
// offline.
//
// When the vmlinux BTF of the pinned 6.12 CI kernel is in the cache of the
// VM runner (os.UserCacheDir()/bpf-loadcheck/<digest>-amd64/vmlinux.btf),
// the objects are also read with it as CO-RE target, and the number of
// programs that still carry ErrCORE is logged.
const (
	// tetragonRepo is the repository and tetragonTag the release the digest
	// below was resolved from on 2026-12-20, the latest stable release then.
	tetragonRepo = "cilium/tetragon"
	tetragonTag  = "v1.8.0"

	// tetragonIndex is the digest of the multi-platform image index of
	// tetragonRepo:tetragonTag.
	tetragonIndex = "sha256:5ed9088a1582131d71b06c98e0d549a37a71ae63ab13aabefc7a47553c822a9d"

	// kernel612BTF is the cache directory, below the vmrun cache, of the
	// 6.12 ci-kernel (internal/vmrun/kernels.txt).
	kernel612BTF = "0845b631b4396741-amd64"
)

// tetragonObjects returns the directory with the extracted bpf_*.o files,
// fetching them when the cache has none.
func tetragonObjects(t *testing.T) string {
	t.Helper()
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Skipf("no user cache dir: %v", err)
	}
	dir := filepath.Join(cache, "bpf-tetragon", strings.TrimPrefix(tetragonIndex, "sha256:")[:16])
	if m, _ := filepath.Glob(filepath.Join(dir, "bpf_*.o")); len(m) > 0 {
		return dir
	}

	tmp := dir + ".partial"
	_ = os.RemoveAll(tmp)
	if err := os.MkdirAll(tmp, 0o755); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(tmp) }()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	c := &ociimage.Client{BaseURL: "https://quay.io", Repo: tetragonRepo}
	err = c.Extract(ctx, tetragonIndex, "amd64",
		func(name string) bool {
			base := path.Base(name)
			return path.Dir(name) == "var/lib/tetragon" && strings.HasPrefix(base, "bpf_") && strings.HasSuffix(base, ".o")
		},
		func(name string, r io.Reader) error {
			f, err := os.Create(filepath.Join(tmp, path.Base(name)))
			if err != nil {
				return err
			}
			if _, err := io.Copy(f, r); err != nil {
				_ = f.Close()
				return err
			}
			return f.Close()
		})
	if err != nil {
		t.Fatalf("fetching %s:%s@%s: %v", tetragonRepo, tetragonTag, tetragonIndex, err)
	}
	if m, _ := filepath.Glob(filepath.Join(tmp, "bpf_*.o")); len(m) == 0 {
		t.Fatalf("no /var/lib/tetragon/bpf_*.o in %s@%s", tetragonRepo, tetragonIndex)
	}
	if err := os.Rename(tmp, dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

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

func TestTetragonObjects(t *testing.T) {
	if os.Getenv("BPF_TETRAGON_OBJECTS") != "1" {
		t.Skip("set BPF_TETRAGON_OBJECTS=1 to fetch and read Tetragon's BPF objects")
	}
	dir := tetragonObjects(t)
	files, err := filepath.Glob(filepath.Join(dir, "bpf_*.o"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no objects in %s: %v", dir, err)
	}
	slices.Sort(files)

	target := tetragonTarget(t)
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
	t.Logf("%s:%s@%s, %d objects\n%s", tetragonRepo, tetragonTag, tetragonIndex, len(files), sb.String())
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

// tetragonKsyms gives every ksym of the collection an address; the values
// do not matter for constructing a VM.
func tetragonKsyms(c *Collection, table map[string]uint64) {
	for _, x := range c.Externs {
		if x.Kind == ebpf.ExternKsym {
			if _, ok := table[x.Name]; !ok {
				table[x.Name] = 0x1000 * uint64(len(table)+1)
			}
		}
	}
}

// Causes that stop a Tetragon program from being constructed, which belong
// to other packages. A cause is the key of the failure after classify; the
// test fails for any program whose failure is not listed, so that a
// regression is caught and the list shrinks as the packages gain the feature.
var tetragonGaps = map[string]string{
	"map type array_of_maps": "ebpf/maps has no map of maps",
	"map type hash_of_maps":  "ebpf/maps has no map of maps",
	"map type stack_trace":   "ebpf/maps has no stack trace map",
	"map type task_storage":  "ebpf/maps has no task storage map",

	"helper 27 (get_stackid)":           "Runtime: helper not implemented",
	"helper 36 (probe_write_user)":      "Runtime: helper not implemented",
	"helper 67 (get_stack)":             "Runtime: helper not implemented",
	"helper 127 (seq_write)":            "Runtime: helper not implemented",
	"helper 158 (get_current_task_btf)": "Runtime: helper not implemented",
	"helper 184 (get_func_ret)":         "Runtime: helper not implemented",
	"helper 193 (ima_file_hash)":        "Runtime: helper not implemented",
}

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
	if os.Getenv("BPF_TETRAGON_OBJECTS") != "1" {
		t.Skip("set BPF_TETRAGON_OBJECTS=1 to fetch and read Tetragon's BPF objects")
	}
	dir := tetragonObjects(t)
	files, _ := filepath.Glob(filepath.Join(dir, "bpf_*.o"))
	slices.Sort(files)
	target := tetragonTarget(t)
	if target == nil {
		t.Skip("no 6.12 kernel BTF in the loadcheck cache")
	}
	stubs := map[string][]ebpf.Instruction{}
	for i := range 8 {
		stubs[fmt.Sprintf("cel_expr_%d", i)] = []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}
	}
	ksyms := map[string]uint64{}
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
		tetragonKsyms(c, ksyms)
		opts := []ebpf.Option{ebpf.WithKfuncs(ebpf.DefaultKfuncs()), ebpf.WithKsyms(ksyms)}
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

// tetragonTarget returns the vmlinux BTF of the 6.12 kernel from the cache of
// the VM runner, or nil.
func tetragonTarget(t *testing.T) *btf.Spec {
	t.Helper()
	cache, err := os.UserCacheDir()
	if err != nil {
		return nil
	}
	p := filepath.Join(cache, "bpf-loadcheck", kernel612BTF, "vmlinux.btf")
	if _, err := os.Stat(p); err != nil {
		return nil
	}
	target, err := btf.LoadFile(p)
	if err != nil {
		t.Logf("target BTF %s: %v", p, err)
		return nil
	}
	return target
}
