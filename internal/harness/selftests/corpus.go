package selftests

import (
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/internal/testelf"
)

// Case is one selftest program that test_loader would run on x86_64 in
// privileged mode and that testelf loaded.
type Case struct {
	// File is the base name of the object, such as "verifier_and.bpf.o".
	File string

	// Func is the program's function name, the test's name.
	Func string

	// Section is the ELF section of the program.
	Section string

	// Type is the program type libbpf derives from Section, and Attach the
	// attach type it implies. Type is ProgUnknown for a section that has no
	// definition.
	Type   ProgType
	Attach AttachType

	// Insns is the runnable program, subprograms appended, map loads
	// resolved to indices of Maps.
	Insns []ebpf.Instruction

	// Maps are all map definitions of the object. The immediates of the
	// pseudo map loads in Insns are indices into this slice. Used are the
	// indices that this program refers to.
	Maps []testelf.MapDef
	Used []int

	// Subprogs are the names of the functions appended to Insns.
	Subprogs []string

	// Externs are the kfuncs and ksyms of the object, for a program that
	// ebpf/object loaded: the immediate of a kfunc call (CALL with source
	// ebpf.CallKfunc) or a ksym load (LD_IMM64 with source
	// ebpf.PseudoBTFID) is an index into it. It is nil otherwise.
	Externs []ebpf.Extern

	// Object is set when ebpf/object loaded the program because testelf
	// could not (see [WithObject]).
	Object bool

	// FuncInfo are the func_info records of Insns for a program that
	// ebpf/object loaded, with type IDs in the object's BTF; nil otherwise
	// (testelf's records are on its own Func).
	FuncInfo []btf.FuncInfo

	// Expect is what the tags say.
	Expect *Expect
}

// Name returns "file:function", unique within a corpus.
func (c *Case) Name() string { return c.File + ":" + c.Func }

// Skip reasons.
const (
	// SkipLoad means testelf could not load the function; Kind says why.
	SkipLoad = "load"

	// SkipArch means an __arch_* tag excludes x86_64.
	SkipArch = "arch"

	// SkipAuxiliary means the function is __auxiliary: loaded with other
	// tests, never a test itself.
	SkipAuxiliary = "auxiliary"

	// SkipUnprivOnly means the tags ask only for unprivileged mode, which
	// this package does not evaluate.
	SkipUnprivOnly = "unpriv-only"

	// SkipLoadMode means __load_if_no_JITed: test_loader would skip it on a
	// kernel with the JIT enabled, which is assumed.
	SkipLoadMode = "load-mode"

	// SkipSpec means a tag could not be parsed; test_loader then does not
	// make a test of the program.
	SkipSpec = "spec"

	// SkipObject means the whole object could not be read; Func is empty.
	SkipObject = "object"
)

// Skip is a function of the corpus that is not a Case.
type Skip struct {
	File    string
	Func    string
	Section string

	// Reason is one of the Skip* constants.
	Reason string

	// Kind refines SkipLoad with the loader's error: "core", "kfunc",
	// "ksym", "kconfig", "global-data", "unsupported-reloc",
	// "unsupported-map" or "other". With [WithObject] it is the error of
	// ebpf/object, the second loader that was tried. It is "" for the other
	// reasons.
	Kind string

	// Detail is the error text or the tag that caused the skip.
	Detail string

	// Err is the loader's error for SkipLoad, or the parse error.
	Err error
}

// Corpus is the result of Load.
type Corpus struct {
	// Objects is the number of objects read.
	Objects int

	// Programs is the number of program functions seen, which is
	// len(Cases) + len(Skips) minus the object-level skips.
	Programs int

	Cases []*Case
	Skips []Skip
}

// SkipCounts returns the number of skips per reason.
func (c *Corpus) SkipCounts() map[string]int {
	m := map[string]int{}
	for _, s := range c.Skips {
		m[s.Reason]++
	}
	return m
}

// loadKinds orders the testelf errors for classification.
var loadKinds = []struct {
	err  error
	kind string
}{
	{testelf.ErrCORE, "core"},
	{testelf.ErrKfunc, "kfunc"},
	{testelf.ErrKsym, "ksym"},
	{testelf.ErrGlobalData, "global-data"},
	{testelf.ErrUnsupportedReloc, "unsupported-reloc"},
	{testelf.ErrUnsupportedMap, "unsupported-map"},
}

// loadKind names the first matching cause in a testelf error. The error is
// a join, so a function can have several; the order above breaks the tie.
func loadKind(err error) string {
	for _, k := range loadKinds {
		if errors.Is(err, k.err) {
			return k.kind
		}
	}
	return "other"
}

// Load reads every *.bpf.o in dir, in name order. It fails when dir cannot
// be read or holds no object. An object that testelf rejects becomes a
// SkipObject entry and the others are still loaded.
func Load(dir string, opts ...Option) (*Corpus, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.bpf.o"))
	if err != nil {
		return nil, err
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("selftests: no *.bpf.o in %s", dir)
	}
	sort.Strings(paths)
	c := &Corpus{}
	for _, p := range paths {
		cases, skips, n, err := LoadFile(p, opts...)
		c.Objects++
		if err != nil {
			c.Skips = append(c.Skips, Skip{
				File: filepath.Base(p), Reason: SkipObject, Detail: err.Error(), Err: err,
			})
			continue
		}
		c.Programs += n
		c.Cases = append(c.Cases, cases...)
		c.Skips = append(c.Skips, skips...)
	}
	return c, nil
}

// LoadFile loads one object. It returns the cases, the skips and the number
// of program functions the object has (subprograms in ".text" are not
// programs). It fails only when testelf cannot read the file.
func LoadFile(path string, opts ...Option) (cases []*Case, skips []Skip, programs int, err error) {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	obj, err := testelf.Load(path)
	if err != nil {
		return nil, nil, 0, err
	}
	file := filepath.Base(path)
	objLoader := &objectLoader{path: path, opts: &o}
	for _, f := range obj.Funcs {
		if f.IsSubprogram() {
			continue
		}
		programs++
		skip := Skip{File: file, Func: f.Name, Section: f.Section}
		exp, perr := ParseExpect(f.Tags)
		if perr != nil {
			skip.Reason, skip.Detail, skip.Err = SkipSpec, perr.Error(), perr
			skips = append(skips, skip)
			continue
		}
		if exp.HasLinearSize {
			switch sectionProgType(f.Section) {
			case ProgSchedCLS, ProgSchedACT, ProgCgroupSKB:
			default:
				skip.Reason, skip.Detail = SkipSpec, "__linear_size for an unsupported program type"
				skips = append(skips, skip)
				continue
			}
		}
		switch {
		case exp.Auxiliary:
			skip.Reason = SkipAuxiliary
		case !exp.RunPriv:
			skip.Reason = SkipUnprivOnly
		case !exp.RunsOn(HostArch):
			skip.Reason, skip.Detail = SkipArch, strings.Join(exp.Arch, ",")
		case exp.Load == LoadNoJITed:
			skip.Reason = SkipLoadMode
		case f.Err != nil && o.object:
			p, oerr := objLoader.program(f.Name, obj.Maps)
			if oerr != nil {
				skip.Reason, skip.Kind = SkipLoad, objectKind(oerr)
				skip.Detail, skip.Err = oerr.Error(), oerr
				break
			}
			typ, attach := SectionType(f.Section)
			cases = append(cases, &Case{
				File: file, Func: f.Name, Section: f.Section,
				Type: typ, Attach: attach,
				Insns: p.insns, Maps: obj.Maps, Used: p.used, Subprogs: p.subprogs,
				Externs: p.externs, Object: true, FuncInfo: p.funcInfo,
				Expect: exp,
			})
			continue
		case f.Err != nil:
			skip.Reason, skip.Kind = SkipLoad, loadKind(f.Err)
			skip.Detail, skip.Err = f.Err.Error(), f.Err
		default:
			typ, attach := SectionType(f.Section)
			cases = append(cases, &Case{
				File: file, Func: f.Name, Section: f.Section,
				Type: typ, Attach: attach,
				Insns: f.Insns, Maps: obj.Maps, Used: f.Maps, Subprogs: f.Subprogs,
				Expect: exp,
			})
			continue
		}
		skips = append(skips, skip)
	}
	return cases, skips, programs, nil
}

func sectionProgType(section string) ProgType {
	t, _ := SectionType(section)
	return t
}
