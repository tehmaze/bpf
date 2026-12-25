//go:build linux

package loadcheck_test

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/object"
	"github.com/tehmaze/bpf/internal/harness/loadcheck"
	"github.com/tehmaze/bpf/internal/harness/selftests"
	"github.com/tehmaze/bpf/internal/testelf"
)

// attachTypes maps libbpf's attach type names to the BPF_* numbers of
// include/uapi/linux/bpf.h (enum bpf_attach_type, v6.18). Names that the
// kernel does not have (cgroup_unix_bind) are absent.
var attachTypes = map[selftests.AttachType]uint32{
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

// needsTarget lists the program types that attach to a kernel function or
// to another program: the kernel wants BTF ids of the target at load time.
var needsTarget = map[loadcheck.ProgType]bool{
	loadcheck.ProgTracing: true, loadcheck.ProgExt: true,
	loadcheck.ProgLSM: true, loadcheck.ProgStructOps: true,
}

const (
	// testDataLen is TEST_DATA_LEN of test_loader.c's do_prog_test_run.
	testDataLen = 64

	// logStats is BPF_LOG_STATS, which older kernels refuse.
	logStats = 4

	maxDetail = 240
)

func progType(name selftests.ProgType) (loadcheck.ProgType, bool) {
	for t := loadcheck.ProgSocketFilter; t <= loadcheck.ProgNetfilter; t++ {
		if t.String() == string(name) {
			return t, true
		}
	}
	return loadcheck.ProgUnspec, false
}

// sectionFlags are the program flags that libbpf derives from the section
// name: syscall programs and the ".s" classes are sleepable, "xdp.frags"
// programs handle fragments.
func sectionFlags(section string) uint32 {
	class, _, _ := strings.Cut(strings.TrimPrefix(section, "?"), "/")
	var flags uint32
	if class == "syscall" || strings.HasSuffix(class, ".s") {
		flags |= selftests.FlagSleepable
	}
	if class == "xdp.frags" {
		flags |= selftests.FlagXDPHasFrags
	}
	return flags
}

// harnessLimits are verifier complaints that name something this harness
// does not provide (BTF for the maps, the mapping of an arena), found in the
// log of a program that is annotated as a success. Such a rejection says
// nothing about the verifier.
var harnessLimits = []struct{ pattern, reason string }{
	{"has to have BTF", loadcheck.ReasonNeedsBTF},
	{"must be set via map_extra or mmap", loadcheck.ReasonNeedsArena},
}

func clip(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > maxDetail {
		s = s[:maxDetail] + "..."
	}
	return s
}

// corpusRunner loads the cases of the corpus one by one.
type corpusRunner struct {
	t     testing.TB
	dir   string // the corpus, to read the BTF of an object again
	flags uint32 // the default program flags this kernel accepts

	syms *loadcheck.KernelSyms // the running kernel's BTF and kallsyms, for externs

	probes map[probeKey]bool
	objs   map[string]*testelf.Object
	blobs  map[string][]byte // the BTF of an object, fixed up

	// colls are the objects read with ebpf/object, for the BTF types of
	// their maps; nil for an object it cannot read.
	colls map[string]*object.Collection
}

// mapBTF returns the BTF key and value types of the map name of a corpus
// file, as ebpf/object reads them and libbpf creates the map: for a
// BTF-defined map the types of its key and value, for a global data map its
// DATASEC and no key. Both are 0 when the object or the map has no BTF.
func (r *corpusRunner) mapBTF(file, name string) (key, value uint32) {
	c, ok := r.colls[file]
	if !ok {
		var err error
		if c, err = object.LoadFile(filepath.Join(r.dir, file)); err != nil {
			r.t.Logf("%s: reading the map BTF: %v", file, err)
		}
		r.colls[file] = c
	}
	if c == nil {
		return 0, 0
	}
	m := c.Map(name)
	if m == nil {
		return 0, 0
	}
	return m.Key, m.Value
}

// object returns the object of a corpus file, read with testelf (the corpus
// loader does not carry the BTF, the func_info or the slots of the maps), or
// nil.
func (r *corpusRunner) object(file string) *testelf.Object {
	obj, ok := r.objs[file]
	if !ok {
		var err error
		if obj, err = testelf.Load(filepath.Join(r.dir, file)); err != nil {
			r.t.Errorf("%s: reading the object again: %v", file, err)
		}
		r.objs[file] = obj
	}
	return obj
}

// btf returns the BTF of an object, made loadable the way libbpf does, and
// the func_info and line_info of a function of it. The result is empty for an
// object without BTF.
func (r *corpusRunner) btf(file, fn string) (blob []byte, fi []loadcheck.FuncInfo, li []loadcheck.LineInfo) {
	obj := r.object(file)
	if obj == nil || len(obj.RawBTF) == 0 {
		return nil, nil, nil
	}
	blob, ok := r.blobs[file]
	if !ok {
		layout, err := loadcheck.ELFLayout(filepath.Join(r.dir, file))
		if err == nil {
			blob, err = loadcheck.FixupBTF(slices.Clone(obj.RawBTF), layout, runningKernel())
		}
		if err != nil {
			// The kernel will refuse what is left, and the record says so.
			r.t.Logf("%s: fixing up the BTF: %v", file, err)
			blob = slices.Clone(obj.RawBTF)
		}
		r.blobs[file] = blob
	}
	if f := obj.Func(fn); f != nil && !f.IsSubprogram() {
		for _, x := range f.FuncInfo {
			fi = append(fi, loadcheck.FuncInfo{InsnOff: x.InsnOff, TypeID: x.TypeID})
		}
		for _, x := range f.LineInfo {
			li = append(li, loadcheck.LineInfo{InsnOff: x.InsnOff, FileNameOff: x.FileNameOff, LineOff: x.LineOff, LineCol: x.LineCol})
		}
	}
	return blob, fi, li
}

// slotPrograms returns the function that makes the programs that fill the
// program arrays of an object (the tail call targets): the function of the
// object with its own maps, type and BTF, loaded like a case without
// annotations.
func (r *corpusRunner) slotPrograms(file string) func(string) *loadcheck.ProgramSpec {
	obj := r.object(file)
	if obj == nil {
		return nil
	}
	return func(name string) *loadcheck.ProgramSpec {
		f := obj.Func(name)
		if f == nil || f.Err != nil || f.IsSubprogram() {
			return nil
		}
		typ, attach := selftests.SectionType(f.Section)
		lt, ok := progType(typ)
		if !ok {
			return nil
		}
		insns, specs, _ := compactMaps(f.Insns, obj.Maps, f.Maps, nil)
		spec := &loadcheck.ProgramSpec{
			Type: lt, AttachType: attachTypes[attach], Flags: r.flags | sectionFlags(f.Section), Name: f.Name,
			Instructions: insns, Maps: specs,
		}
		spec.BTF, spec.FuncInfo, spec.LineInfo = r.btf(file, f.Name)
		return spec
	}
}

type probeKey struct {
	typ    loadcheck.ProgType
	attach uint32
	flags  uint32
}

// trivial is "r0 = 0; exit", the smallest program that every type that
// needs no attach target loads.
var trivial = []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}

// probe reports whether the kernel loads the trivial program with these
// parameters.
func (r *corpusRunner) probe(typ loadcheck.ProgType, attach, flags uint32) bool {
	k := probeKey{typ, attach, flags}
	if v, ok := r.probes[k]; ok {
		return v
	}
	res, err := loadcheck.LoadEBPF(loadcheck.ProgramSpec{
		Type: typ, AttachType: attach, Flags: flags, Instructions: trivial,
	}, loadcheck.WithLogLevel(1))
	v := err == nil && res.Loaded
	r.probes[k] = v
	return v
}

// defaultFlags are the flags test_loader adds to every program
// (testing_prog_flags in testing_helpers.c): those of the two that the
// kernel accepts.
func (r *corpusRunner) defaultFlags() uint32 {
	var flags uint32
	for _, f := range []uint32{selftests.FlagTestRndHi32, selftests.FlagTestRegInvariants} {
		if r.probe(loadcheck.ProgSocketFilter, 0, f) {
			flags |= f
		}
	}
	return flags
}

// unsupported finds out whether a rejection without a log is the kernel not
// knowing the program type, the attach type or the flags, and returns the
// reason, or "" when the trivial program loads with these parameters (so the
// rejection belongs to the program).
func (r *corpusRunner) unsupported(typ loadcheck.ProgType, attach, flags uint32) string {
	switch {
	case r.probe(typ, attach, flags):
		return ""
	case !r.probe(typ, 0, 0):
		return loadcheck.ReasonProgType
	case !r.probe(typ, attach, 0):
		return loadcheck.ReasonAttachType
	}
	return loadcheck.ReasonFlags
}

// compact keeps the maps that the program uses, in order, and renumbers the
// map loads. It returns the instructions, the specs and, for each spec, its
// index in c.Maps. The slots of a program array are left empty.
func compact(c *selftests.Case) (insns []ebpf.Instruction, specs []loadcheck.MapSpec, orig []int) {
	return compactMaps(c.Insns, c.Maps, c.Used, nil)
}

// compactMaps is compact for any program of an object. slotProgram makes the
// ProgramSpec of a function that fills a program array; with nil the slots
// of program arrays are skipped.
func compactMaps(code []ebpf.Instruction, defs []testelf.MapDef, usedMaps []int, slotProgram func(name string) *loadcheck.ProgramSpec) (insns []ebpf.Instruction, specs []loadcheck.MapSpec, orig []int) {
	// usedMaps misses maps that only a subprogram refers to: add what the
	// instructions load, and the maps that the slots of a map of maps hold.
	isMapLoad := func(ins ebpf.Instruction) bool {
		return ins.Op == ebpf.OpLdImm64 && (ins.Src == ebpf.PseudoMapFD || ins.Src == ebpf.PseudoMapValue)
	}
	want := map[int]bool{}
	for _, i := range usedMaps {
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
	for i := range want {
		if i >= 0 && i < len(defs) {
			orig = append(orig, i)
		}
	}
	slices.Sort(orig)
	renum := map[int]int{}
	for n, i := range orig {
		renum[i] = n
	}
	for _, i := range orig {
		specs = append(specs, mapSpec(defs[i], renum, slotProgram))
	}
	insns = make([]ebpf.Instruction, len(code))
	copy(insns, code)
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
	return insns, specs, orig
}

// mapSpec turns a map definition into what loadcheck creates, as libbpf
// would: with the contents and the freezing of a global data section, the
// template of a map of maps and the slots of a map of maps or program array.
func mapSpec(d testelf.MapDef, renum map[int]int, slotProgram func(name string) *loadcheck.ProgramSpec) loadcheck.MapSpec {
	spec := loadcheck.MapSpec{
		Name: d.Name, Type: maps.Type(d.Type), KeySize: d.KeySize,
		ValueSize: d.ValueSize, MaxEntries: d.MaxEntries, Flags: d.Flags, MapExtra: d.MapExtra,
		Init: d.Init, Freeze: d.ReadOnly,
	}
	// libbpf fills in what the definition leaves out.
	if d.Type == 4 { // BPF_MAP_TYPE_PERF_EVENT_ARRAY
		spec.KeySize, spec.ValueSize = 4, 4
	}
	if n, err := loadcheck.LibbpfMaxEntries(spec.Type, spec.MaxEntries); err == nil {
		spec.MaxEntries = n
	}
	// A jump table is an array of struct bpf_insn_array_value (orig_off,
	// xlated_off, jitted_off, padding): the kernel wants the original
	// offsets in, and the map frozen, before it verifies the program.
	for _, target := range d.JumpTable {
		v := make([]byte, 16)
		binary.NativeEndian.PutUint32(v, target)
		spec.Elems = append(spec.Elems, v)
	}
	if d.Inner != nil {
		in := mapSpec(*d.Inner, renum, slotProgram)
		spec.Inner = &in
	}
	for _, sl := range d.Slots {
		switch {
		case sl.Func != "" && slotProgram != nil:
			if p := slotProgram(sl.Func); p != nil {
				spec.Slots = append(spec.Slots, loadcheck.MapSlot{Index: sl.Index, Program: p})
			}
		case sl.Func == "":
			if n, ok := renum[sl.Map]; ok {
				spec.Slots = append(spec.Slots, loadcheck.MapSlot{Index: sl.Index, Map: n})
			}
		}
	}
	return spec
}

func ours(ev selftests.Result) string {
	switch ev.Verify {
	case selftests.AgreeAccept, selftests.FalseAccept:
		return "accept"
	case selftests.AgreeReject, selftests.FalseReject:
		return "reject"
	}
	return ev.Verify
}

// run loads one case and builds its record.
func (r *corpusRunner) run(c *selftests.Case) loadcheck.Record {
	exp := c.Expect
	rec := loadcheck.Record{
		Suite: loadcheck.SuiteSelftests, Feature: c.Name(),
		Expected: loadcheck.VerdictPresent,
	}
	if exp.Priv.Failure {
		rec.Expected = loadcheck.VerdictAbsent
	}
	st := &loadcheck.Selftest{
		File: c.File, Func: c.Func, ProgType: string(c.Type), AttachType: string(c.Attach),
		Msgs: len(exp.Priv.Msgs),
	}
	rec.Selftest = st
	inconclusive := func(reason, detail string) loadcheck.Record {
		rec.Verdict, rec.Reason, rec.Detail = loadcheck.VerdictInconclusive, reason, clip(detail)
		return rec
	}

	if series, ok := knownCrashes[c.Name()]; ok && slices.Contains(series, runningKernel().String()) {
		return inconclusive(loadcheck.ReasonKernelCrash, "known to crash Linux "+runningKernel().String())
	}

	typ, ok := progType(c.Type)
	if !ok {
		return inconclusive(loadcheck.ReasonUnknownSection, c.Section)
	}
	var attachID uint32
	if needsTarget[typ] {
		id, ok, err := loadcheck.VmlinuxAttachID(c.Section)
		switch {
		case !ok || errors.Is(err, os.ErrNotExist):
			return inconclusive(loadcheck.ReasonNeedsTarget, c.Section)
		case errors.Is(err, loadcheck.ErrNoAttachTarget):
			return inconclusive(loadcheck.ReasonNoTarget, err.Error())
		case err != nil:
			return inconclusive(loadcheck.ReasonNeedsTarget, err.Error())
		}
		attachID = id
	}
	attach, flags := attachTypes[c.Attach], (r.flags|exp.Flags|sectionFlags(c.Section))&^exp.ClearFlags
	st.Flags = flags
	level := max(exp.LogLevel, 1)
	st.LogLevel = level

	ev := selftests.Evaluate(c)
	st.Ours = ours(ev)

	insns, specs, orig := compactMaps(c.Insns, c.Maps, c.Used, r.slotPrograms(c.File))
	var fdArray []int32
	if len(c.Externs) > 0 {
		var err error
		if insns, fdArray, err = r.syms.ResolveExterns(insns, c.Externs); err != nil {
			var ee *loadcheck.ExternError
			if errors.As(err, &ee) {
				return inconclusive(ee.Reason, ee.Msg)
			}
			return inconclusive(loadcheck.ReasonExternUnresolved, err.Error())
		}
	}
	spec := loadcheck.ProgramSpec{
		Type: typ, AttachType: attach, Flags: flags, Name: c.Func,
		Instructions: insns, Maps: specs, AttachBTFID: attachID, FDArray: fdArray,
	}
	spec.BTF, spec.FuncInfo, spec.LineInfo = r.btf(c.File, c.Func)
	if len(spec.BTF) > 0 {
		for i := range specs {
			specs[i].BTFKey, specs[i].BTFValue = r.mapBTF(c.File, c.Maps[orig[i]].Name)
		}
	}
	if c.Object {
		// testelf could not load the function, so it has no records:
		// ebpf/object's func_info, against the same BTF, and no line_info.
		spec.FuncInfo, spec.LineInfo = nil, nil
		for _, x := range c.FuncInfo {
			spec.FuncInfo = append(spec.FuncInfo, loadcheck.FuncInfo{InsnOff: x.InsnOff, TypeID: x.TypeID})
		}
		if err := checkObjectFuncInfo(spec.BTF, c); err != nil {
			return inconclusive(reasonObjectFuncInfo, err.Error())
		}
	}
	load := func(level int) (*loadcheck.Program, loadcheck.Result, error) {
		return loadcheck.LoadProgram(spec, loadcheck.WithLogLevel(level), loadcheck.WithLogBuffer(1<<20, 1<<27))
	}
	prog, res, err := load(level)
	if err == nil && prog == nil && res.Errno == syscall.EINVAL && res.Log == "" && level&logStats != 0 {
		// A kernel that predates BPF_LOG_STATS refuses the level.
		level &^= logStats
		st.LogLevel = level
		prog, res, err = load(level)
	}
	defer func() { _ = prog.Close() }()

	var mapErr *loadcheck.MapError
	var slotErr *loadcheck.SlotError
	switch {
	case errors.As(err, &mapErr):
		return inconclusive(loadcheck.ReasonMapCreate, err.Error())
	case errors.As(err, &slotErr):
		return inconclusive(loadcheck.ReasonSlot, err.Error())
	case errors.Is(err, loadcheck.ErrEBPFUnavailable):
		return inconclusive(loadcheck.ReasonDenied, err.Error())
	case err != nil:
		r.t.Errorf("%s: %v", c.Name(), err)
		return inconclusive("harness-error", err.Error())
	}
	rec.Release = res.Release
	st.BTF = res.BTF
	if res.BTF == loadcheck.BTFDropped {
		st.BTFErr = lastLine(res.BTFLog)
		if st.BTFErr == "" {
			st.BTFErr = res.BTFErrno.Error()
		}
	}
	rec.Loaded = res.Loaded
	rec.Errno = int(res.Errno)
	if !res.Loaded {
		if res.Log == "" {
			if reason := r.unsupported(typ, attach, flags); reason != "" {
				return inconclusive(reason, res.Errno.Error())
			}
		}
		rec.Detail = clip(res.Errno.Error())
		if len(res.Errors) > 0 {
			rec.Detail = clip(res.Errors[len(res.Errors)-1].String())
			for _, e := range res.Errors {
				rec.VerifierErrors = append(rec.VerifierErrors, clip(e.String()))
			}
		}
	}
	if c.Object && !res.Loaded && res.BTF == loadcheck.BTFDropped {
		// Loaded without the BTF that the kernel refused, the program has
		// no func_info either, which global functions and kfunc calls
		// need: the rejection is the harness's.
		return inconclusive(reasonObjectBTFDropped, "BTF refused: "+st.BTFErr+"; "+rec.Detail)
	}
	if c.Object && !res.Loaded && objectBTFRejected(rec.Detail) {
		// The kernel refused the debug information or an extern's BTF ID
		// that this harness made, not the program.
		return inconclusive(reasonObjectBTF, rec.Detail)
	}
	if !res.Loaded && !exp.Priv.Failure {
		for _, h := range harnessLimits {
			if strings.Contains(res.Log, h.pattern) {
				return inconclusive(h.reason, rec.Detail)
			}
		}
	}
	rec.Verdict = loadcheck.VerdictAbsent
	if res.Loaded {
		rec.Verdict = loadcheck.VerdictPresent
	}

	if res.BTF == loadcheck.BTFDropped && res.Loaded == exp.Priv.Failure && btfOutdated(res) {
		// Judged without the BTF it was written for, and not as annotated.
		return inconclusive(loadcheck.ReasonBTFUnsupported, "BTF refused: "+res.BTFErrno.Error()+"; "+rec.Detail)
	}

	if len(exp.Priv.Msgs) > 0 {
		if err := selftests.MatchLog(exp.Priv.Msgs, res.Log); err != nil {
			st.MsgMatch, st.MsgErr = new(false), clip(err.Error())
		} else {
			st.MsgMatch = new(true)
		}
	}
	if st.Ours == "accept" || st.Ours == "reject" {
		st.OursAgree = new((st.Ours == "accept") == res.Loaded)
	}

	if res.Loaded && exp.Priv.WillExecute() {
		r.runProgram(c, prog, orig, ev, st)
	}
	return rec
}

// runProgram seeds the maps and runs a loaded program the way test_loader's
// do_prog_test_run does: 64 zero bytes in, one repetition.
func (r *corpusRunner) runProgram(c *selftests.Case, prog *loadcheck.Program, orig []int, ev selftests.Result, st *loadcheck.Selftest) {
	want := c.Expect.Priv.Retval
	st.WantAny = want == selftests.PointerValue
	if !st.WantAny {
		st.Want = &want
	}
	if i, val, ok := selftests.SeedValue(c); ok {
		for n, o := range orig {
			if o != i {
				continue
			}
			if err := prog.UpdateMap(n, make([]byte, 4), val); err != nil {
				st.RunErr = "seeding: " + clip(err.Error())
				return
			}
		}
	}
	rv, err := prog.TestRunWith(runOptions(c))
	if err != nil {
		st.RunErr = clip(err.Error())
		return
	}
	got := int32(rv) //nolint:gosec // the kernel compares 32 bits
	st.Got = &got
	st.RetvalAgree = new(st.WantAny || got == want)
	if ev.Got != nil {
		st.VMGot = ev.Got
		st.VMAgree = new(*ev.Got == got)
	}
}

// sizeofSKBuff is large enough for struct __sk_buff on every release: the
// kernel takes a longer context as long as the tail is zero.
const (
	sizeofSKBuff   = 192
	skbDataEndOff  = 80
	testDataOutLen = testDataLen << 2
)

// runOptions are the arguments of test_loader's do_prog_test_run: 64 zero
// bytes in, a buffer four times as large for the data out and one
// repetition; a program of type syscall gets nothing at all. For a case with
// a __linear_size the context is a struct __sk_buff whose data_end is the
// size of the linear area.
func runOptions(c *selftests.Case) loadcheck.TestRunOptions {
	if c.Type == selftests.ProgSyscall {
		return loadcheck.TestRunOptions{}
	}
	opts := loadcheck.TestRunOptions{Data: make([]byte, testDataLen), DataOutSize: testDataOutLen, Repeat: 1}
	if c.Expect.HasLinearSize && c.Expect.LinearSize != 0 {
		opts.Ctx = make([]byte, sizeofSKBuff)
		binary.NativeEndian.PutUint32(opts.Ctx[skbDataEndOff:], uint32(c.Expect.LinearSize))
	}
	return opts
}

// knownCrashes lists the programs that crash a kernel release when it loads
// them, by "file:function" and the release series ("7.0"). Such a program is
// not loaded: the oops would end the run and lose the cases behind it.
//
//   - verifier_subprog_precision.bpf.o:ld_abs_backtrack_both_paths: a page
//     fault in the verifier's precision backtracking (__mark_chain_precision,
//     reached from check_alu_op) when the program is loaded with its BTF, on
//     7.0.13 and 7.1.12 (x86-64; an arm64 7.0 kernel oopsed in bpf_check as
//     well). 6.18.67, 6.19.12, 7.2.7 and 7.3.8 are not affected. Upstream
//     387b1baefbb7 ("bpf: backtrack_insn(): Handle ld_{abs,ind} subprog exit
//     edge", CVE-2026-98085) fixes it in 7.3 and in 7.2.7, 6.18.57, 6.12.114
//     and 6.6.160; 7.0 and 7.1 reached end of life without it. 5.10, 5.15 and
//     6.1 carry the backport that caused it but not the fix: they load the
//     program without crashing, but their precision trace walks the
//     subprogram with the caller's registers.
//   - verifier_btf_flex_array.bpf.o:stash_and_peek: a divide error in
//     btf_struct_walk (reached from btf_struct_access) on 7.1.12 and 7.2.7
//     (x86-64) when the program reads a local kptr, stashed in a map, whose
//     struct ends in a flexible array of zero-sized elements. It takes the
//     map's BTF types to get there. 4.19 to 7.0 refuse the program before
//     that walk; 7.3.8 rejects the access. Upstream b0b3dc665296 ("bpf: Fix
//     divide-by-zero in btf_struct_walk()") fixes it in 7.3; 7.1 and 7.2
//     reached end of life without it.
var knownCrashes = map[string][]string{
	"verifier_subprog_precision.bpf.o:ld_abs_backtrack_both_paths": {"7.0", "7.1"},
	"verifier_btf_flex_array.bpf.o:stash_and_peek":                 {"7.1", "7.2"},
}

// lastLine returns the last non-empty line of a log.
func lastLine(log string) string {
	lines := strings.Split(strings.TrimSpace(log), "\n")
	return clip(strings.Join(lines[max(0, len(lines)-2):], " | "))
}

// btfOutdated reports whether a refusal of the BTF is the release being too
// old for it (a kind it does not have, as every object has decl tags that
// need Linux 5.17), and not a flaw of the blob that libbpf would hit as well:
// libbpf treats BTF as optional and loads the program without it, which is
// what the harness does too.
func btfOutdated(res loadcheck.Result) bool {
	if res.BTFErrno != syscall.EINVAL {
		return true
	}
	log := strings.ToLower(res.BTFLog)
	return log == "" || strings.Contains(log, "kind") || strings.Contains(log, "unsupported") || strings.Contains(log, "btf_info")
}

// skipRecord is the record of a program that the corpus loader did not make
// a case of.
func skipRecord(s selftests.Skip) loadcheck.Record {
	reason := loadcheck.ReasonSkipPrefix + s.Reason
	if s.Kind != "" {
		reason += ":" + s.Kind
	}
	feature := s.File
	if s.Func != "" {
		feature += ":" + s.Func
	}
	return loadcheck.Record{
		Suite: loadcheck.SuiteSelftests, Feature: feature, Verdict: loadcheck.VerdictInconclusive,
		Reason: reason, Detail: clip(s.Detail),
		Selftest: &loadcheck.Selftest{File: s.File, Func: s.Func},
	}
}

// TestSelftestCorpus loads every program of the kernel's verifier selftests
// (BPF_SELFTESTS_DIR, else build/selftests in the repository) into the
// running kernel as root, and compares the kernel's verdict, verifier log
// and return value with the annotations and with this module's verifier and
// interpreter. It writes one record per program. A disagreement is data and
// does not fail the test: only a failure of the harness does.
//
// The corpus contains programs that crash some kernels (a verifier bug turns
// a rejected or accepted program into an oops), so the test runs only where
// LOADCHECK_DISPOSABLE_KERNEL=1 says that the kernel can be thrown away, as
// in the virtual machines of bpf-loadcheck run, which set it. Without it the
// test skips, and so do the host runs (make loadcheck-host). The environment
// variable BPF_SELFTESTS_RUN, a regular expression, restricts the run to the
// cases whose "file:function" name matches.
func TestSelftestCorpus(t *testing.T) {
	needEBPF(t)
	if os.Getenv("LOADCHECK_DISPOSABLE_KERNEL") != "1" {
		t.Skip("the selftest corpus can crash a kernel: set LOADCHECK_DISPOSABLE_KERNEL=1 to run it on a kernel you can lose (bpf-loadcheck run does)")
	}
	dir := os.Getenv("BPF_SELFTESTS_DIR")
	if dir == "" {
		dir = repoPath("build", "selftests")
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		t.Skipf("no selftest corpus at %s (set BPF_SELFTESTS_DIR, or run make corpus)", dir)
	}
	syms := loadcheck.ReadKernelSyms()
	loadTestModules(t, syms)
	corpus, err := selftests.Load(dir, corpusOptions(syms)...)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	run := &corpusRunner{t: t, dir: dir, syms: syms, probes: map[probeKey]bool{}, objs: map[string]*testelf.Object{}, blobs: map[string][]byte{}, colls: map[string]*object.Collection{}}
	run.flags = run.defaultFlags()

	for _, s := range corpus.Skips {
		emit(t, skipRecord(s), false)
	}
	var verdicts [3]int // present, absent, inconclusive
	var disagree, kernelHit int
	var only *regexp.Regexp
	if expr := os.Getenv("BPF_SELFTESTS_RUN"); expr != "" {
		var err error
		if only, err = regexp.Compile(expr); err != nil {
			t.Fatalf("BPF_SELFTESTS_RUN: %v", err)
		}
	}
	for _, c := range corpus.Cases {
		if only != nil && !only.MatchString(c.Name()) {
			continue
		}
		rec := run.run(c)
		rec.Compare()
		emit(t, rec, false)
		switch rec.Verdict {
		case loadcheck.VerdictPresent:
			verdicts[0]++
		case loadcheck.VerdictAbsent:
			verdicts[1]++
		default:
			verdicts[2]++
		}
		if rec.Agree != nil && !*rec.Agree {
			disagree++
			t.Logf("%s: kernel %s, annotation %s: %s", rec.Feature, rec.Verdict, rec.Expected, rec.Detail)
		}
		if rec.Selftest != nil && rec.Selftest.Got != nil {
			kernelHit++
		}
	}
	k, rel := loadcheck.RunningKernel()
	t.Logf("kernel %s (%s): %d cases, %d skipped by the loader; loaded %d, rejected %d, not run %d; "+
		"%d disagree with the annotation; %d ran with a return value; flags %#x; %s",
		k, rel, len(corpus.Cases), len(corpus.Skips), verdicts[0], verdicts[1], verdicts[2], disagree,
		kernelHit, run.flags, time.Since(start).Round(time.Second))

	// A corpus that never reaches the kernel is a broken harness.
	if len(corpus.Cases) == 0 {
		t.Fatal("the corpus has no cases")
	}
	if verdicts[0]+verdicts[1] == 0 {
		t.Error("no program reached the verifier")
	}
}
