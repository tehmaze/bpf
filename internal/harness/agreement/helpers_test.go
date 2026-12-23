package agreement_test

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	stdmaps "maps"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
	"github.com/tehmaze/bpf/internal/harness/kernelbtf"
	"github.com/tehmaze/bpf/internal/harness/selftests"
	"github.com/tehmaze/bpf/internal/testelf"
)

// Suite names, as in verdicts.tsv.
const (
	suiteSelftests = "selftests"
	suiteClang     = "verifier-clang"
)

// category is how our verdict on one program and kernel compares with the
// kernel's.
type category string

const (
	// catAgree is a match of accept or reject. catAgreeKind is the subset of
	// rejections where our kind also equals the kind of the kernel's message;
	// a cell of that category counts as agree too.
	catAgree     category = "agree"
	catAgreeKind category = "agree-kind"

	// catUnsound is a program we accept and the kernel rejects: the
	// dangerous disagreement.
	catUnsound category = "we-accept-kernel-rejects"

	// catOverStrict is a program we reject and the kernel accepts.
	catOverStrict category = "we-reject-kernel-accepts"

	// catNotJudged is a program the verifier answers with ErrNotImplemented.
	catNotJudged category = "not-judged"

	// catPanic and catTimeout are a Verify call that panics or does not
	// return within [caseTimeout].
	catPanic   category = "panic"
	catTimeout category = "timeout"
)

// categories lists the categories in the column order of the matrix.
var categories = []category{
	catAgree, catAgreeKind, catUnsound, catOverStrict, catNotJudged, catPanic, catTimeout,
}

// isAgree reports whether c counts as agreement.
func (c category) isAgree() bool { return c == catAgree || c == catAgreeKind }

// caseTimeout bounds one Verify call by wall-clock time. The verdict never
// depends on it: the walk ends on its own step budget (the complexity
// limit), which is the same on every machine, and the slowest case of the
// corpus takes about two minutes to reach it. The timeout only catches a
// walk that hangs, and a timed-out cell never fails the regression check,
// since a slow or shared machine would otherwise make it flaky. The
// environment variable BPF_AGREEMENT_CASE_TIMEOUT (a time.Duration)
// overrides it.
var caseTimeout = func() time.Duration {
	if d, err := time.ParseDuration(os.Getenv("BPF_AGREEMENT_CASE_TIMEOUT")); err == nil && d > 0 {
		return d
	}
	return 10 * time.Minute
}()

// kernels is the header of verdicts.tsv: the releases in column order.
type kernels struct {
	// Releases are the full releases, "6.1.194".
	Releases []string

	// Versions are the series as the verifier names them, "6.1".
	Versions []bpf.KernelVersion
}

// verdict is one cell of verdicts.tsv.
type verdict struct {
	// Accepted is true for "A"; Rejected for "R:<kind>". A cell that is
	// neither is inconclusive.
	Accepted, Rejected bool

	// Kind is the slug after "R:".
	Kind string
}

// conclusive reports whether the cell says something about the verifier.
func (v verdict) conclusive() bool { return v.Accepted || v.Rejected }

type verdictRow struct {
	Suite, Case string
	Cells       []verdict
}

// readVerdicts parses verdicts.tsv.
func readVerdicts(path string) (kernels, []verdictRow, error) {
	var ks kernels
	f, err := os.Open(path)
	if err != nil {
		return ks, nil, err
	}
	defer func() { _ = f.Close() }()
	var rows []verdictRow
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		fields := strings.Split(line, "\t")
		if strings.HasPrefix(line, "#") {
			for _, rel := range fields[2:] {
				v, err := bpf.ParseKernelVersion(rel)
				if err != nil {
					return ks, nil, err
				}
				ks.Releases = append(ks.Releases, rel)
				ks.Versions = append(ks.Versions, v)
			}
			continue
		}
		if len(fields) != 2+len(ks.Releases) {
			return ks, nil, fmt.Errorf("%s: %d fields in %q, want %d", path, len(fields), fields[0], 2+len(ks.Releases))
		}
		row := verdictRow{Suite: fields[0], Case: fields[1]}
		for _, c := range fields[2:] {
			switch {
			case c == "A":
				row.Cells = append(row.Cells, verdict{Accepted: true})
			case strings.HasPrefix(c, "R:"):
				row.Cells = append(row.Cells, verdict{Rejected: true, Kind: c[2:]})
			default:
				row.Cells = append(row.Cells, verdict{})
			}
		}
		rows = append(rows, row)
	}
	return ks, rows, sc.Err()
}

// kindRule maps a kernel message slug that contains sub to a kind.
type kindRule struct {
	sub  string
	kind verifier.Kind
}

// kindRules is searched in order: the first rule whose substring occurs in
// the slug decides. The order matters where a slug fits two rules (a
// context access is also an "invalid access").
var kindRules = []kindRule{
	{"too-large", verifier.KindComplexity},
	{"complexity", verifier.KindComplexity},
	{"processed", verifier.KindComplexity},
	{"back-edge", verifier.KindLoop},
	{"infinite-loop", verifier.KindLoop},
	{"combined-stack", verifier.KindLimit},
	{"too-many", verifier.KindLimit},
	{"call-stack", verifier.KindLimit},
	{"at-program-exit", verifier.KindReturn},
	{"at-callback-return", verifier.KindReturn},
	{"at-subprogram-exit", verifier.KindReturn},
	{"stores-into-ctx", verifier.KindContext},
	{"loads-from-ctx", verifier.KindContext},
	{"bpf_atomic-stores-into", verifier.KindMemAccess},
	{"bpf_atomic-loads-from", verifier.KindMemAccess},
	{"bpf_xadd-stores-into", verifier.KindMemAccess},
	{"invalid-may_goto", verifier.KindStructure},
	{"unreachable", verifier.KindStructure},
	{"jump-out-of-range", verifier.KindStructure},
	{"unknown-opcode", verifier.KindStructure},
	{"last-insn", verifier.KindStructure},
	{"uses-reserved-fields", verifier.KindStructure},
	{"unrecognized-bpf_ld_imm", verifier.KindStructure},
	{"call-to-invalid-destination", verifier.KindStructure},
	{"bpf_exit-instruction-in-main", verifier.KindStructure},
	{"div-by-zero", verifier.KindStructure},
	{"number-of-funcs", verifier.KindStructure},
	{"same-insn", verifier.KindStructure},
	{"invalid-atomic-opcode", verifier.KindStructure},
	{"bpf_ld-abs", verifier.KindStructure},
	{"ld_abs-is-only-allowed", verifier.KindStructure},
	{"frame-pointer-is-read-only", verifier.KindStructure},
	{"bpf_ja-bpf_x", verifier.KindStructure},
	{"invalid-bpf_context", verifier.KindContext},
	{"dereference-of-modified-ctx", verifier.KindContext},
	{"variable-ctx-access", verifier.KindContext},
	{"negative-offset-ctx", verifier.KindContext},
	{"invalid-sock-access", verifier.KindContext},
	{"invalid-sock_common-access", verifier.KindContext},
	{"invalid-tcp_sock-access", verifier.KindContext},
	{"invalid-access-to-flow-keys", verifier.KindContext},
	{"invalid-tracepoint-buffer", verifier.KindContext},
	{"pointer-arithmetic", verifier.KindPointerArith},
	{"math-between", verifier.KindPointerArith},
	{"pointer-pointer-prohibited", verifier.KindPointerArith},
	{"tried-to-subtract-pointer", verifier.KindPointerArith},
	{"bitwise-operator-on-pointer", verifier.KindPointerArith},
	{"bit-pointer-arithmetic", verifier.KindPointerArith},
	{"subtraction-from-stack-pointer", verifier.KindPointerArith},
	{"pointer-offset-is-not-allowed", verifier.KindPointerArith},
	{"leaks-addr", verifier.KindPointerArith},
	{"prohibited", verifier.KindPointerArith},
	{"read_ok", verifier.KindUninit},
	{"invalid-read-from-stack", verifier.KindUninit},
	{"invalid-indirect-read-from-stack", verifier.KindUninit},
	{"initialize-on-every-path", verifier.KindUninit},
	{"uninit", verifier.KindUninit},
	{"invalid-func", verifier.KindHelper},
	{"unknown-func", verifier.KindHelper},
	{"cannot-pass-map_type", verifier.KindHelper},
	{"-expected", verifier.KindHelper},
	{"caller-passes-invalid-args", verifier.KindHelper},
	{"program-of-this-type-cannot-use", verifier.KindHelper},
	{"must-be-referenced", verifier.KindHelper},
	{"arg-reference", verifier.KindHelper},
	{"get_local_storage", verifier.KindHelper},
	{"tail_call", verifier.KindHelper},
	{"func-bpf_", verifier.KindHelper},
	{"helper-access", verifier.KindHelper},
	{"invalid-zero-sized-read", verifier.KindHelper},
	{"sleepable-programs", verifier.KindHelper},
	{"must-have-zero-offset-when-passed", verifier.KindHelper},
	{"pass-a-value-with-one-of", verifier.KindHelper},
	{"no-direct-value-access", verifier.KindHelper},
	{"unreleased-reference", verifier.KindHelper},
	{"expected-prog-array-map", verifier.KindHelper},
	{"use-a-helper-allowed", verifier.KindHelper},
	{"arg-type", verifier.KindHelper},
	{"do-not-change-this-pointer", verifier.KindPointerArith},
	{"unbounded-variable-offset", verifier.KindMemAccess},
	{"make-sure-that-a-null-check", verifier.KindMemAccess},
	{"invalid-mem-access", verifier.KindMemAccess},
	{"invalid-access-to-", verifier.KindMemAccess},
	{"invalid-write-to-stack", verifier.KindMemAccess},
	{"invalid-stack", verifier.KindMemAccess},
	{"misaligned", verifier.KindMemAccess},
	{"outside-of-the-packet", verifier.KindMemAccess},
	{"min-value-is", verifier.KindMemAccess},
	{"max-value-is", verifier.KindMemAccess},
	{"unbounded-memory-access", verifier.KindMemAccess},
	{"add-or-adjust-a-bounds-check", verifier.KindMemAccess},
	{"invalid-variable-offset", verifier.KindMemAccess},
	{"invalid-variable-buffer", verifier.KindMemAccess},
	{"invalid-indirect-access", verifier.KindMemAccess},
	{"cannot-write-into", verifier.KindMemAccess},
	{"forbidden", verifier.KindMemAccess},
	{"access-beyond", verifier.KindMemAccess},
	{"only-read-from", verifier.KindMemAccess},
	{"value-makes-map_value", verifier.KindMemAccess},
	{"clamp-or-bounds-check", verifier.KindMemAccess},
	{"invalid-size-of-register", verifier.KindMemAccess},
	{"variable-stack-access", verifier.KindMemAccess},
	{"before-dereferencing", verifier.KindMemAccess},
	{"add-a-null-check", verifier.KindMemAccess},
	{"is-bpf_array", verifier.KindMemAccess},
	{"avoid-using-the-register", verifier.KindMemAccess},
	{"allowed-range", verifier.KindMemAccess},
	{"insn_array", verifier.KindMemAccess},
	{"keep-the-pointer", verifier.KindMemAccess},
}

// kernelKind maps the slug of a kernel rejection to the kind that the
// verifier would give it. Slugs that no rule knows are [verifier.KindOther].
func kernelKind(slug string) verifier.Kind {
	for _, r := range kindRules {
		if strings.Contains(slug, r.sub) {
			return r.kind
		}
	}
	return verifier.KindOther
}

// program is a case to judge.
type program struct {
	Suite, Case string
	Prog        *verifier.Program

	// Values describes the values of Prog.Maps beyond what a MapSpec says.
	Values []valueFields

	// ByRelease has the program relocated against the BTF of a release
	// whose code differs from Prog's, by series.
	ByRelease map[bpf.KernelVersion]*verifier.Program
}

// forKernel returns the program to judge on release v.
func (p program) forKernel(v bpf.KernelVersion) *verifier.Program {
	if r, ok := p.ByRelease[bpf.KernelVersion{Major: v.Major, Minor: v.Minor}]; ok {
		return r
	}
	return p.Prog
}

// valueFields are the special fields of a map's values, from its BTF.
type valueFields struct {
	HasTimer bool
	TimerOff uint32
	Kptrs    []maps.KptrField

	// Other names the first field of a kernel type that package maps has no
	// way to describe, such as "bpf_wq".
	Other string

	// Inner are the fields of the inner maps of a map of maps.
	Inner *valueFields
}

// clangSectionTypes maps the section of a clang fixture (the last part of
// its name) to the program type it is loaded as, as loadcheck does.
var clangSectionTypes = map[string]progs.Type{
	"socket": progs.TypeSocketFilter,
	"tc":     progs.TypeSchedCLS,
	"text":   progs.TypeSocketFilter,
}

// clangPrograms decodes the little-endian fixtures of ebpf/testdata/clang.
func clangPrograms(dir string) ([]program, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.bpfel.*.bin"))
	if err != nil {
		return nil, err
	}
	var out []program
	for _, file := range files {
		name := strings.TrimSuffix(filepath.Base(file), ".bin")
		typ, ok := clangSectionTypes[name[strings.LastIndex(name, ".")+1:]]
		if !ok {
			continue
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		insns, err := ebpf.Decode(raw, binary.LittleEndian)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		out = append(out, program{
			Suite: suiteClang, Case: name,
			Prog: &verifier.Program{Instructions: insns, Type: typ},
		})
	}
	return out, nil
}

// attachTypes maps libbpf's attach type names to the BPF_* numbers of enum
// bpf_attach_type.
var attachTypes = map[selftests.AttachType]progs.AttachType{
	selftests.AttachCgroupInetIngress:    0,
	selftests.AttachCgroupInetEgress:     1,
	selftests.AttachCgroupInetSockCreate: 2,
	selftests.AttachCgroupSockOps:        3,
	selftests.AttachSKSKBStreamParser:    4,
	selftests.AttachSKSKBStreamVerdict:   5,
	selftests.AttachCgroupDevice:         6,
	selftests.AttachSKMsgVerdict:         7,
	selftests.AttachCgroupInet4Bind:      8,
	selftests.AttachCgroupInet6Bind:      9,
	selftests.AttachCgroupInet4Connect:   10,
	selftests.AttachCgroupInet6Connect:   11,
	selftests.AttachCgroupInet4PostBind:  12,
	selftests.AttachCgroupInet6PostBind:  13,
	selftests.AttachCgroupUDP4Sendmsg:    14,
	selftests.AttachCgroupUDP6Sendmsg:    15,
	selftests.AttachLIRCMode2:            16,
	selftests.AttachFlowDissector:        17,
	selftests.AttachCgroupSysctl:         18,
	selftests.AttachCgroupUDP4Recvmsg:    19,
	selftests.AttachCgroupUDP6Recvmsg:    20,
	selftests.AttachCgroupGetsockopt:     21,
	selftests.AttachCgroupSetsockopt:     22,
	selftests.AttachTraceRawTP:           23,
	selftests.AttachTraceFentry:          24,
	selftests.AttachTraceFexit:           25,
	selftests.AttachModifyReturn:         26,
	selftests.AttachLSMMac:               27,
	selftests.AttachTraceIter:            28,
	selftests.AttachCgroupInet4Getpeer:   29,
	selftests.AttachCgroupInet6Getpeer:   30,
	selftests.AttachCgroupInet4Getsock:   31,
	selftests.AttachCgroupInet6Getsock:   32,
	selftests.AttachXDPDevmap:            33,
	selftests.AttachCgroupInetSockRel:    34,
	selftests.AttachXDPCpumap:            35,
	selftests.AttachSKLookup:             36,
	selftests.AttachXDP:                  37,
	selftests.AttachSKReuseportSelect:    39,
	selftests.AttachSKReuseportMigrate:   40,
	selftests.AttachPerfEvent:            41,
	selftests.AttachTraceKprobeMulti:     42,
	selftests.AttachLSMCgroup:            43,
	selftests.AttachNetfilter:            45,
	selftests.AttachTCXIngress:           46,
	selftests.AttachTCXEgress:            47,
	selftests.AttachTraceUprobeMulti:     48,
	selftests.AttachCgroupUnixConnect:    49,
	selftests.AttachCgroupUnixSendmsg:    50,
	selftests.AttachCgroupUnixRecvmsg:    51,
	selftests.AttachCgroupUnixGetpeer:    52,
	selftests.AttachCgroupUnixGetsock:    53,
	selftests.AttachNetkitPrimary:        54,
	selftests.AttachNetkitPeer:           55,
	selftests.AttachTraceKprobeSession:   56,
	selftests.AttachTraceUprobeSession:   57,
}

// progType finds the program type that libbpf calls name.
func progType(name selftests.ProgType) (progs.Type, bool) {
	for t := progs.TypeSocketFilter; t <= progs.TypeNetfilter; t++ {
		if t.String() == string(name) {
			return t, true
		}
	}
	return progs.TypeUnspec, false
}

// selftestPrograms loads the corpus in dir and converts every case whose
// program type is known. What testelf cannot load goes through ebpf/object,
// with CO-RE relocated against the cached 7.3 BTF (the corpus's release)
// when there is one. A case whose relocated code differs on another release
// of vers also gets the code relocated against that release's BTF, which is
// what the kernel's own run of the case did.
func selftestPrograms(dir string, vers ...bpf.KernelVersion) ([]program, error) {
	opt := selftests.WithObject()
	if spec, err := kernelbtf.Cached("7.3"); err == nil {
		opt = selftests.WithTargetBTF(spec)
	}
	corpus, err := selftests.Load(dir, opt)
	if err != nil {
		return nil, err
	}
	specs := map[string]*btf.Spec{}
	var out []program
	byCase := map[string]int{}
	for _, c := range corpus.Cases {
		if p, ok := caseProgram(dir, specs, c); ok {
			byCase[p.Case] = len(out)
			out = append(out, p)
		}
	}
	seen := map[bpf.KernelVersion]bool{{Major: 7, Minor: 3}: true}
	for _, v := range vers {
		key := bpf.KernelVersion{Major: v.Major, Minor: v.Minor}
		if seen[key] {
			continue
		}
		seen[key] = true
		target := kernelSpec(key)
		if target == nil {
			continue
		}
		rel, err := selftests.Load(dir, selftests.WithTargetBTF(target))
		if err != nil {
			continue
		}
		for _, c := range rel.Cases {
			i, ok := byCase[c.Name()]
			if !ok {
				continue
			}
			p, ok := caseProgram(dir, specs, c)
			if !ok || reflect.DeepEqual(p.Prog.Instructions, out[i].Prog.Instructions) {
				continue
			}
			if out[i].ByRelease == nil {
				out[i].ByRelease = map[bpf.KernelVersion]*verifier.Program{}
			}
			out[i].ByRelease[key] = p.Prog
		}
	}
	return out, nil
}

// caseProgram converts a case. specs caches the BTF of the objects.
func caseProgram(dir string, specs map[string]*btf.Spec, c *selftests.Case) (program, bool) {
	typ, ok := progType(c.Type)
	if !ok {
		return program{}, false
	}
	spec, seen := specs[c.File]
	if !seen {
		// An object without BTF leaves every subprogram static.
		spec, _ = btf.LoadFile(filepath.Join(dir, c.File))
		specs[c.File] = spec
	}
	insns, maps, values := compactMaps(c.Insns, c.Maps, c.Used, spec)
	prog := &verifier.Program{
		Instructions: insns, Type: typ, AttachType: attachTypes[c.Attach], AttachTo: attachTarget(c.Section),
		Maps: maps, GPL: true, Flags: caseFlags(c), Externs: c.Externs,
	}
	if fi := funcInfo(spec, c); fi != nil {
		prog.BTF, prog.FuncInfo = spec, fi
	}
	return program{Suite: suiteSelftests, Case: c.Name(), Prog: prog, Values: values}, true
}

// attachTarget returns the part of an ELF section after its prefix, which
// names the attach target of a tracing or LSM program: "file_open" for
// "lsm.s/file_open".
func attachTarget(section string) string {
	_, target, _ := strings.Cut(section, "/")
	return target
}

var kernelSpecs struct {
	sync.Mutex
	byRelease map[bpf.KernelVersion]*btf.Spec
}

// kernelSpec returns the cached vmlinux BTF of the oracle's kernel of
// release v, and nil when it is not cached: tracing and LSM programs are then
// not judged.
func kernelSpec(v bpf.KernelVersion) *btf.Spec {
	key := bpf.KernelVersion{Major: v.Major, Minor: v.Minor}
	kernelSpecs.Lock()
	defer kernelSpecs.Unlock()
	if s, ok := kernelSpecs.byRelease[key]; ok {
		return s
	}
	if kernelSpecs.byRelease == nil {
		kernelSpecs.byRelease = map[bpf.KernelVersion]*btf.Spec{}
	}
	s, err := kernelbtf.Cached(fmt.Sprintf("%d.%d", v.Major, v.Minor))
	if err != nil {
		s = nil
	}
	kernelSpecs.byRelease[key] = s
	return s
}

// funcInfo builds the func_info records of a case from the BTF of its
// object: the subprograms follow the main function in the order of
// Subprogs, and each starts at a call target. It returns nil when the
// records cannot be matched up.
func funcInfo(spec *btf.Spec, c *selftests.Case) []btf.FuncInfo {
	if spec == nil {
		return nil
	}
	targets := map[int]bool{}
	slot := 0
	for _, in := range c.Insns {
		if in.Op == ebpf.OpCall && in.Src == ebpf.CallPseudo ||
			in.Op == ebpf.OpLdImm64 && in.Src == ebpf.PseudoFunc {
			targets[slot+1+int(in.Imm)] = true
		}
		slot += in.Slots()
	}
	starts := slices.Sorted(stdmaps.Keys(targets))
	if len(starts) != len(c.Subprogs) {
		return nil
	}
	main := spec.Func(c.Func)
	if main == nil {
		return nil
	}
	out := []btf.FuncInfo{{InsnOff: 0, TypeID: main.ID}}
	for i, name := range c.Subprogs {
		f := spec.Func(name)
		if f == nil {
			return nil
		}
		out = append(out, btf.FuncInfo{InsnOff: uint32(starts[i]), TypeID: f.ID})
	}
	return out
}

func isMapLoad(ins ebpf.Instruction) bool {
	return ins.Op == ebpf.OpLdImm64 && (ins.Src == ebpf.PseudoMapFD || ins.Src == ebpf.PseudoMapValue)
}

// compactMaps keeps the maps that the program uses, in order, and renumbers
// the map loads, as loadcheck does before it creates the maps.
func compactMaps(code []ebpf.Instruction, defs []testelf.MapDef, used []int, spec *btf.Spec) ([]ebpf.Instruction, []verifier.MapSpec, []valueFields) {
	want := map[int]bool{}
	for _, i := range used {
		want[i] = true
	}
	for _, ins := range code {
		if isMapLoad(ins) {
			want[int(ins.Imm)] = true
		}
	}
	for changed := true; changed; {
		changed = false
		for i := range want {
			if i < 0 || i >= len(defs) {
				continue
			}
			for _, sl := range defs[i].Slots {
				if sl.Map >= 0 && !want[sl.Map] {
					want[sl.Map], changed = true, true
				}
			}
		}
	}
	var orig []int
	for i := range want {
		if i >= 0 && i < len(defs) {
			orig = append(orig, i)
		}
	}
	slices.Sort(orig)
	renum := map[int]int{}
	var specs []verifier.MapSpec
	var values []valueFields
	for n, i := range orig {
		renum[i] = n
		v := mapValue(defs[i], spec)
		specs = append(specs, mapSpecFields(mapSpec(defs[i], spec), v))
		values = append(values, v)
	}
	insns := slices.Clone(code)
	for i, ins := range insns {
		if !isMapLoad(ins) {
			continue
		}
		if n, ok := renum[int(ins.Imm)]; ok {
			ins.Imm = int32(n)
			ins.Imm64 = ins.Imm64&^0xffffffff | uint64(uint32(n))
			insns[i] = ins
		}
	}
	return insns, specs, values
}

func mapSpec(d testelf.MapDef, spec *btf.Spec) verifier.MapSpec {
	s := verifier.MapSpec{
		Name: d.Name, Type: maps.Type(d.Type), KeySize: d.KeySize,
		ValueSize: d.ValueSize, MaxEntries: d.MaxEntries, Flags: d.Flags,
		Frozen: d.ReadOnly, Value: d.Init,
	}
	s.SpinLockOff, s.HasSpinLock = spinLock(spec, d.Value)
	// libbpf fills in what the definition leaves out.
	if d.Type == 4 { // BPF_MAP_TYPE_PERF_EVENT_ARRAY
		s.KeySize, s.ValueSize = 4, 4
		if s.MaxEntries == 0 {
			s.MaxEntries = uint32(runtime.NumCPU())
		}
	}
	s.JumpTable = d.JumpTable
	if d.Inner != nil {
		in := mapSpec(*d.Inner, spec)
		s.Inner = &in
	}
	return s
}

// mapSpecFields gives s the timer and the kptr fields of the
// values f describes, and of its inner maps' values.
func mapSpecFields(s verifier.MapSpec, f valueFields) verifier.MapSpec {
	s.HasTimer, s.TimerOff = f.HasTimer, f.TimerOff
	s.Kptrs = append(s.Kptrs, f.Kptrs...)
	if s.Inner != nil && f.Inner != nil {
		in := mapSpecFields(*s.Inner, *f.Inner)
		s.Inner = &in
	}
	return s
}

// mapValue finds the special fields in the values of the map d.
func mapValue(d testelf.MapDef, spec *btf.Spec) valueFields {
	var f valueFields
	f.add(spec, d.Value, 0)
	if d.Inner != nil {
		in := mapValue(*d.Inner, spec)
		f.Inner = &in
	}
	return f
}

// add records the special fields of type id of spec, which lies off bytes
// into the value: in the members of a struct, the elements of an array and
// the variables of a data section.
func (f *valueFields) add(spec *btf.Spec, id, off uint32) {
	t := resolveType(spec, id)
	if t == nil {
		return
	}
	switch t.Kind {
	case btf.KindStruct:
		switch t.Name {
		case "bpf_spin_lock":
			return // MapSpec has it.
		case "bpf_timer":
			f.HasTimer, f.TimerOff = true, off
			return
		case "bpf_wq", "bpf_task_work", "bpf_res_spin_lock", "bpf_list_head", "bpf_list_node",
			"bpf_rb_root", "bpf_rb_node", "bpf_refcount":
			if f.Other == "" {
				f.Other = t.Name
			}
			return
		}
		for _, m := range t.Members {
			f.add(spec, m.Type, off+m.Offset/8)
		}
	case btf.KindDatasec:
		for _, v := range t.Secs {
			if vt := &spec.Types[v.Type]; vt.Kind == btf.KindVar {
				f.add(spec, vt.Ref, off+v.Offset)
			}
		}
	case btf.KindArray:
		// The first element is enough to know that there is a field.
		f.add(spec, t.Ref, off)
	case btf.KindPtr:
		tag := &spec.Types[t.Ref]
		if tag.Kind != btf.KindTypeTag {
			return
		}
		switch tag.Name {
		case "kptr", "kptr_ref", "kptr_untrusted", "percpu_kptr":
			f.Kptrs = append(f.Kptrs, maps.KptrField{Offset: off, Tag: tag.Name, Type: tag.Ref, BTF: spec, Name: structName(spec, tag.Ref)})
		case "uptr":
			if f.Other == "" {
				f.Other = tag.Name
			}
		}
	}
}

// structName returns the name of the struct that type id of spec resolves to.
func structName(spec *btf.Spec, id uint32) string {
	if t := resolveType(spec, id); t != nil {
		return t.Name
	}
	return ""
}

// spinLock finds the struct bpf_spin_lock in the value type id of spec, in
// a member or a member of a nested struct, and returns its byte offset.
func spinLock(spec *btf.Spec, id uint32) (uint32, bool) {
	t := resolveType(spec, id)
	if t == nil || t.Kind != btf.KindStruct {
		return 0, false
	}
	for _, m := range t.Members {
		mt := resolveType(spec, m.Type)
		if mt == nil || mt.Kind != btf.KindStruct {
			continue
		}
		if mt.Name == "bpf_spin_lock" {
			return m.Offset / 8, true
		}
		if off, ok := spinLock(spec, mt.ID); ok {
			return m.Offset/8 + off, true
		}
	}
	return 0, false
}

// resolveType returns type id of spec past its typedefs and qualifiers.
func resolveType(spec *btf.Spec, id uint32) *btf.Type {
	for spec != nil && id != 0 && int(id) < len(spec.Types) {
		t := &spec.Types[id]
		switch t.Kind {
		case btf.KindTypedef, btf.KindVolatile, btf.KindConst, btf.KindRestrict, btf.KindTypeTag:
			id = t.Ref
			continue
		}
		return t
	}
	return nil
}

// outcome is what one guarded Verify call did.
type outcome struct {
	Res      *verifier.Result
	Err      error
	Panicked bool
	TimedOut bool
	Detail   string
}

// guarded runs Verify with a recover and a timeout.
func guarded(p *verifier.Program, v bpf.KernelVersion) outcome {
	ctx, cancel := context.WithTimeout(context.Background(), caseTimeout)
	defer cancel()
	done := make(chan outcome, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- outcome{Panicked: true, Detail: fmt.Sprint(r)}
			}
		}()
		res, err := verifier.Verify(p, verifier.WithKernel(v), verifier.WithKernelBTF(kernelSpec(v)))
		done <- outcome{Res: res, Err: err}
	}()
	select {
	case o := <-done:
		return o
	case <-ctx.Done():
		return outcome{TimedOut: true, Detail: "no result after " + caseTimeout.String()}
	}
}

// cell is the comparison of one program with one kernel.
type cell struct {
	Suite, Case, Kernel string
	Cat                 category
	Msg                 string
}

// classify compares an outcome with the kernel's verdict.
func classify(k verdict, o outcome) (category, string) {
	switch {
	case o.Panicked:
		return catPanic, "panic: " + o.Detail
	case o.TimedOut:
		return catTimeout, o.Detail
	case o.Err == nil:
		if k.Accepted {
			return catAgree, ""
		}
		return catUnsound, "accepted"
	case errors.Is(o.Err, verifier.ErrNotImplemented):
		return catNotJudged, o.Err.Error()
	case k.Accepted:
		return catOverStrict, o.Err.Error()
	}
	var ve *verifier.Error
	if errors.As(o.Err, &ve) && ve.Kind == kernelKind(k.Kind) {
		return catAgreeKind, ""
	}
	return catAgree, ""
}

// runAll judges every program on every kernel where the kernel's cell is
// conclusive. The programs are spread over GOMAXPROCS workers and the
// result is sorted.
func runAll(ks kernels, rows map[[2]string][]verdict, list []program) []cell {
	jobs := make(chan program)
	var (
		mu  sync.Mutex
		out []cell
		wg  sync.WaitGroup
	)
	for range runtime.GOMAXPROCS(0) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range jobs {
				cells := rows[[2]string{p.Suite, p.Case}]
				var mine []cell
				for i, k := range cells {
					if !k.conclusive() {
						continue
					}
					cat, msg := classify(k, guarded(p.forKernel(ks.Versions[i]), ks.Versions[i]))
					mine = append(mine, cell{p.Suite, p.Case, ks.Releases[i], cat, msg})
				}
				mu.Lock()
				out = append(out, mine...)
				mu.Unlock()
			}
		}()
	}
	for _, p := range list {
		jobs <- p
	}
	close(jobs)
	wg.Wait()
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Suite != b.Suite {
			return a.Suite < b.Suite
		}
		if a.Case != b.Case {
			return a.Case < b.Case
		}
		return a.Kernel < b.Kernel
	})
	return out
}

// counts is one row of the matrix.
type counts struct {
	Judged int
	By     map[category]int
}

func (c *counts) add(cat category) {
	if c.By == nil {
		c.By = map[category]int{}
	}
	c.Judged++
	c.By[cat]++
	if cat == catAgreeKind {
		c.By[catAgree]++
	}
}

// percent is the agreement of the judged cells, in tenths of a percent.
func (c counts) percent() string {
	if c.Judged == 0 {
		return "-"
	}
	return fmt.Sprintf("%.1f%%", 100*float64(c.By[catAgree])/float64(c.Judged))
}

// tally counts the cells per suite and kernel.
func tally(cells []cell) map[string]map[string]*counts {
	out := map[string]map[string]*counts{}
	for _, c := range cells {
		if out[c.Suite] == nil {
			out[c.Suite] = map[string]*counts{}
		}
		if out[c.Suite][c.Kernel] == nil {
			out[c.Suite][c.Kernel] = &counts{}
		}
		out[c.Suite][c.Kernel].add(c.Cat)
	}
	return out
}

const matrixIntro = `# Verifier agreement matrix

How often ` + "`ebpf/verifier`" + ` gives the verdict of the Linux verifier, on the cases of
` + "`verdicts.tsv`" + ` that a kernel judged (it accepted or rejected the program).
"agree-kind" is the part of "agree" where both reject and the kinds match;
"agreement" is agree over judged. Regenerate it with:

    BPF_SELFTESTS_DIR=$PWD/build/selftests go test -C internal/harness ./agreement -run TestAgreement -update-agreement
`

// renderMatrix writes the matrix, one table per suite.
func renderMatrix(ks kernels, cells []cell) string {
	var b strings.Builder
	b.WriteString(matrixIntro)
	t := tally(cells)
	suites := make([]string, 0, len(t))
	for s := range t {
		suites = append(suites, s)
	}
	sort.Strings(suites)
	for _, s := range suites {
		fmt.Fprintf(&b, "\n## %s\n\n", s)
		b.WriteString("| kernel | judged | agree | agree-kind | we-accept-kernel-rejects | we-reject-kernel-accepts | not-judged | panic | timeout | agreement |\n")
		b.WriteString("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
		var total counts
		row := func(name string, c *counts) {
			fmt.Fprintf(&b, "| %s | %d |", name, c.Judged)
			for _, cat := range categories {
				fmt.Fprintf(&b, " %d |", c.By[cat])
			}
			fmt.Fprintf(&b, " %s |\n", c.percent())
		}
		for _, rel := range ks.Releases {
			c := t[s][rel]
			if c == nil {
				c = &counts{}
			}
			row(rel, c)
			total.Judged += c.Judged
			if total.By == nil {
				total.By = map[category]int{}
			}
			for k, v := range c.By {
				total.By[k] += v
			}
		}
		row("**total**", &total)
	}
	return b.String()
}

// gapKey names a cell.
type gapKey struct{ Suite, Case, Kernel string }

// gapLimit clips our message in the test log.
const gapLimit = 120

// clipMsg flattens a message to one line of at most gapLimit bytes.
func clipMsg(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > gapLimit {
		s = s[:gapLimit]
	}
	return s
}

// gapCodes are the codes of known_gaps.tsv. A cell that the kernel did not
// judge is gapNotRun.
var gapCodes = map[category]byte{
	catAgree: '.', catAgreeKind: '.', catNotJudged: 'n', catUnsound: 'U',
	catOverStrict: 'x', catPanic: 'P', catTimeout: 'T',
}

const gapNotRun = '-'

// renderGaps writes one line per case that has a cell that is not
// agreement: the suite, the case and a code per kernel column.
func renderGaps(ks kernels, cells []cell) string {
	var b strings.Builder
	b.WriteString("#suite\tcase")
	for _, rel := range ks.Releases {
		b.WriteString("\t" + rel)
	}
	b.WriteString("\n")
	col := map[string]int{}
	for i, rel := range ks.Releases {
		col[rel] = i
	}
	for i := 0; i < len(cells); {
		j := i
		for j < len(cells) && cells[j].Suite == cells[i].Suite && cells[j].Case == cells[i].Case {
			j++
		}
		codes := make([]byte, len(ks.Releases))
		for k := range codes {
			codes[k] = gapNotRun
		}
		gap := false
		for _, c := range cells[i:j] {
			codes[col[c.Kernel]] = gapCodes[c.Cat]
			gap = gap || !c.Cat.isAgree()
		}
		if gap {
			fmt.Fprintf(&b, "%s\t%s\t%s\n", cells[i].Suite, cells[i].Case, strings.Join(strings.Split(string(codes), ""), "\t"))
		}
		i = j
	}
	return b.String()
}

// readGaps parses known_gaps.tsv into the recorded category of each cell
// that is not agreement.
func readGaps(path string) (map[gapKey]category, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	byCode := map[byte]category{}
	for c, code := range gapCodes {
		if !c.isAgree() {
			byCode[code] = c
		}
	}
	var rels []string
	out := map[gapKey]category{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		fields := strings.Split(line, "\t")
		if strings.HasPrefix(line, "#") {
			rels = fields[2:]
			continue
		}
		if len(fields) != 2+len(rels) {
			return nil, fmt.Errorf("%s: malformed line %q", path, line)
		}
		for i, code := range fields[2:] {
			if cat, ok := byCode[code[0]]; ok && len(code) == 1 {
				out[gapKey{fields[0], fields[1], rels[i]}] = cat
			}
		}
	}
	return out, sc.Err()
}

// regressions compares the cells with the recorded gaps. A cell regresses
// when it is not agreement and not recorded, when it is a panic that is not
// recorded as such, or when a recorded not-judged or
// we-reject-kernel-accepts has become we-accept-kernel-rejects. A timeout
// never regresses: it measures the machine, not the verifier (see
// caseTimeout). improved counts the recorded gaps that now agree.
func regressions(cells []cell, gaps map[gapKey]category) (bad []string, improved int) {
	for _, c := range cells {
		rec, listed := gaps[gapKey{c.Suite, c.Case, c.Kernel}]
		switch {
		case c.Cat == catTimeout:
		case c.Cat.isAgree():
			if listed {
				improved++
			}
		case !listed:
			bad = append(bad, fmt.Sprintf("%s %s on %s: %s (not recorded): %s", c.Suite, c.Case, c.Kernel, c.Cat, clipMsg(c.Msg)))
		case rec != c.Cat && c.Cat == catPanic:
			bad = append(bad, fmt.Sprintf("%s %s on %s: %s (recorded %s): %s", c.Suite, c.Case, c.Kernel, c.Cat, rec, clipMsg(c.Msg)))
		case c.Cat == catUnsound && (rec == catNotJudged || rec == catOverStrict):
			bad = append(bad, fmt.Sprintf("%s %s on %s: %s (recorded %s)", c.Suite, c.Case, c.Kernel, c.Cat, rec))
		}
	}
	return bad, improved
}

// caseFlags returns the prog_flags that the oracle loaded a case with: those
// its section implies (a ".s" section is sleepable) and those its __flag tags
// set or clear.
func caseFlags(c *selftests.Case) uint32 {
	var flags uint32
	class, _, _ := strings.Cut(strings.TrimPrefix(c.Section, "?"), "/")
	if strings.HasSuffix(class, ".s") {
		flags |= verifier.FlagSleepable
	}
	if c.Expect != nil {
		flags = (flags | c.Expect.Flags) &^ c.Expect.ClearFlags
	}
	return flags & (verifier.FlagStrictAlignment | verifier.FlagAnyAlignment | verifier.FlagSleepable)
}
