package verifier

import (
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// paramKind is how a global function sees one of its arguments.
type paramKind uint8

// param is an argument of a global function.
type param struct {
	kind paramKind

	// size is the size of what a paramMem points to.
	size int
}

const (
	// paramScalar is an integer argument: the function gets an unknown
	// scalar.
	paramScalar paramKind = iota

	// paramCtx is a pointer to the program's context: the caller passes
	// the context pointer unmoved, the function gets it back.
	paramCtx

	// paramMem is a pointer to memory of a known size: the caller passes
	// that much memory or a null pointer, and the function has to check
	// for null.
	paramMem

	// paramMemNonNull is a paramMem tagged arg:nonnull, which the function
	// need not check.
	paramMemNonNull
)

// globalFunc is a subprogram with global linkage. The kernel checks one on
// its own, from the argument types in its BTF, and a call to it only checks
// the arguments: the caller gets an unknown scalar back, whatever the body
// does.
type globalFunc struct {
	start  int
	sub    int
	name   string
	params []param

	// void marks a function without a return value.
	void bool

	// err is why the function cannot be checked: a rejection the kernel
	// makes for its declaration, or a shape the walk does not model. It is
	// returned when the function is checked or called.
	err error

	// queued is set once the function waits for its own walk.
	queued bool
}

// globalsSince is the first release that checks global functions on their
// own. Older kernels treat every subprogram as static.
const globalsMajor, globalsMinor = 5, 6

// lazyGlobalsSince: from this release the kernel checks only the global
// functions that a call reaches, and it knows the arg: declaration tags of
// their arguments. Older ones check every global function.
const lazyGlobalsMajor, lazyGlobalsMinor = 6, 8

// memArgsSince: Linux 5.15 takes pointers to memory as arguments of global
// functions and Linux 5.10 does not. The releases between them were not
// measured.
const memArgsMajor, memArgsMinor = 5, 15

// globalsOf finds the global functions of p from its BTF and func_info. It
// returns nil when the program has none or the kernel predates them. func_info
// that does not name the function of every subprogram leaves the program
// unjudged: a subprogram without a record may be a global function.
func globalsOf(p *Program, c *config, g *graph) (map[int]*globalFunc, error) {
	if len(p.FuncInfo) == 0 || !c.since(globalsMajor, globalsMinor) {
		return nil, nil
	}
	if p.BTF == nil {
		return nil, notImpl("func_info without BTF")
	}
	var out map[int]*globalFunc
	named := make([]bool, len(g.starts))
	for _, fi := range p.FuncInfo {
		start := int(fi.InsnOff)
		if start == 0 {
			continue
		}
		sub, ok := slices.BinarySearch(g.starts, start)
		if !ok {
			return nil, notImpl("func_info for instruction %d, which starts no subprogram", start)
		}
		fn := p.BTF.Type(fi.TypeID)
		if fn == nil || fn.Kind != btf.KindFunc {
			return nil, notImpl("func_info for the subprogram at %d names no function", start)
		}
		named[sub] = true
		if fn.Linkage == btf.LinkageExtern {
			// No kernel takes a BTF with an extern function. A loader may
			// make it static, or global, which the kernel checks on its own.
			return nil, notImpl("func_info for the subprogram at %d names the extern function %s()", start, fn.Name)
		}
		if fn.Linkage != btf.LinkageGlobal {
			continue
		}
		if out == nil {
			out = map[int]*globalFunc{}
		}
		out[start] = describeGlobal(p, c, fn, start, sub)
	}
	for sub, start := range g.starts {
		if start != 0 && !named[sub] {
			return nil, notImpl("func_info has no record for the subprogram at %d", start)
		}
	}
	return out, nil
}

// describeGlobal reads the prototype of the global function fn.
func describeGlobal(p *Program, c *config, fn *btf.Type, start, sub int) *globalFunc {
	gf := &globalFunc{start: start, sub: sub, name: fn.Name}
	proto := p.BTF.Type(fn.Ref)
	if proto == nil || proto.Kind != btf.KindFuncProto {
		gf.err = notImpl("global function %s() has no prototype", fn.Name)
		return gf
	}
	if len(proto.Params) > 5 {
		gf.err = notImpl("global function %s() has %d arguments", fn.Name, len(proto.Params))
		return gf
	}
	gf.void = proto.Ref == 0
	tagged := c.since(lazyGlobalsMajor, lazyGlobalsMinor)
	for i, prm := range proto.Params {
		var tags []string
		if tagged {
			tags = paramTags(p.BTF, fn.ID, i)
		}
		k, err := classifyParam(p, c, fn.Name, i, prm.Type, tags)
		if err != nil {
			gf.err = err
			return gf
		}
		gf.params = append(gf.params, k)
	}
	return gf
}

// paramTags returns the declaration tags of argument i of the function fn.
func paramTags(spec *btf.Spec, fn uint32, i int) []string {
	var out []string
	for _, t := range spec.Types {
		if t.Kind == btf.KindDeclTag && t.Ref == fn && t.CompIdx == int32(i) {
			out = append(out, t.Name)
		}
	}
	return out
}

// argTagSince gives the first release that knows each arg: tag.
var argTagSince = map[string][2]uint16{
	"arg:ctx":       {6, 8},
	"arg:nonnull":   {6, 8},
	"arg:nullable":  {6, 8},
	"arg:trusted":   {6, 8},
	"arg:arena":     {6, 9},
	"arg:untrusted": {6, 13},
}

// classifyParam decides how a global function sees argument i of type id.
func classifyParam(p *Program, c *config, fn string, i int, id uint32, tags []string) (param, error) {
	ctxTag, nonNull, nullable := false, false, false
	for _, tag := range tags {
		since, known := argTagSince[tag]
		if len(tag) < 4 || tag[:4] != "arg:" {
			continue
		}
		if !known || !c.since(since[0], since[1]) {
			return param{}, errf(KindHelper, "arg#%d has unsupported set of tags", i)
		}
		switch tag {
		case "arg:ctx":
			ctxTag = true
		case "arg:nonnull":
			nonNull = true
		case "arg:nullable":
			nullable = true
		default:
			return param{}, notImpl("argument %d of global function %s() is tagged %s", i, fn, tag)
		}
	}
	if ctxTag && (nonNull || nullable) {
		return param{}, notImpl("argument %d of global function %s() has more than one tag", i, fn)
	}
	t := p.BTF.Strip(id)
	if t == nil {
		return param{}, notImpl("argument %d of global function %s() has a dangling type", i, fn)
	}
	switch t.Kind {
	case btf.KindInt, btf.KindEnum, btf.KindEnum64:
		if ctxTag || nonNull || nullable {
			return param{}, notImpl("argument %d of global function %s() is a scalar with a tag", i, fn)
		}
		return param{kind: paramScalar}, nil
	case btf.KindPtr:
	default:
		return param{}, notImpl("argument %d of global function %s() is a %s", i, fn, t.Kind)
	}
	name, void := pointeeName(p.BTF, t.Ref)
	if ctxTag {
		if void || slices.Contains(taggedCtxNames(p.Type), name) || p.Type == progs.TypeTracepoint && name != "" {
			return param{kind: paramCtx}, nil
		}
		return param{}, notImpl("argument %d of global function %s() points to %q, tagged arg:ctx", i, fn, name)
	}
	if name != "" && name == canonicalCtxName(p.Type) {
		if nonNull || nullable {
			return param{}, notImpl("argument %d of global function %s() is the context, with a tag", i, fn)
		}
		return param{kind: paramCtx}, nil
	}
	if !c.since(5, 11) {
		// Only the context may be passed by reference.
		return param{}, errf(KindHelper, "Arg#%d type PTR in %s() is not supported yet", i, fn)
	}
	if !c.since(memArgsMajor, memArgsMinor) {
		return param{}, notImpl("argument %d of global function %s() points to %q before Linux 5.15", i, fn, name)
	}
	if why := unmeasuredPointee(p, t.Ref, name); why != "" {
		return param{}, notImpl("argument %d of global function %s() points to %s", i, fn, why)
	}
	size, err := p.BTF.Sizeof(t.Ref)
	if void && !c.since(lazyGlobalsMajor, lazyGlobalsMinor) {
		return param{}, errf(KindHelper, "Validating %s() func: arg#%d pointer type void must point to a scalar or a struct with scalar members", fn, i)
	}
	if err != nil {
		return param{}, errf(KindHelper, "arg#%d reference type %q size cannot be determined", i, name)
	}
	if nullable {
		return param{}, errf(KindHelper, "arg#%d has invalid combination of tags", i)
	}
	if size == 0 || size > math.MaxInt32 {
		return param{}, notImpl("argument %d of global function %s() points to a type of %d bytes", i, fn, size)
	}
	if nonNull {
		return param{kind: paramMemNonNull, size: int(size)}, nil
	}
	return param{kind: paramMem, size: int(size)}, nil
}

// contextNames are the types that some program type or release takes for the
// context when a global function has a pointer to one.
var contextNames = map[string]bool{
	"__sk_buff": true, "xdp_md": true, "sk_msg_md": true, "sk_reuseport_md": true,
	"pt_regs": true, "user_pt_regs": true, "user_regs_struct": true,
}

// unmeasuredPointee names the type that a pointer argument points to when the
// kernel may take it for something else than plain memory, and "" otherwise.
// The kernel gives a meaning to names of its own, and in tracing programs to a
// pointer to a 64-bit integer.
func unmeasuredPointee(p *Program, id uint32, name string) string {
	for range 16 {
		t := p.BTF.Type(id)
		if t == nil {
			break
		}
		if t.Kind == btf.KindTypeTag {
			return "a type tagged " + t.Name
		}
		if contextNames[t.Name] || strings.HasPrefix(t.Name, "bpf_") {
			return strconv.Quote(t.Name)
		}
		switch t.Kind {
		case btf.KindConst, btf.KindVolatile, btf.KindRestrict, btf.KindTypedef:
			id = t.Ref
			continue
		case btf.KindInt:
			if t.Size == 8 && unmeasuredWordPointer[p.Type] {
				return strconv.Quote(name) + " in " + p.Type.String() + " programs"
			}
		}
		break
	}
	return ""
}

// unmeasuredWordPointer are the program types whose context may be a row of
// 64-bit integers, for which no release was asked what it takes a pointer to one
// for. In all others it is plain memory.
var unmeasuredWordPointer = map[progs.Type]bool{
	progs.TypeRawTracepointWritable: true, progs.TypeTracing: true, progs.TypeStructOps: true,
	progs.TypeExt: true, progs.TypeLSM: true, progs.TypeSyscall: true, progs.TypeNetfilter: true,
}

// pointeeName returns the name that a pointer to type id points to: the
// name of the first typedef, struct or union on the way, or of the integer.
// void reports a pointer to void.
func pointeeName(spec *btf.Spec, id uint32) (name string, void bool) {
	for range 16 {
		if id == 0 {
			return "", true
		}
		t := spec.Type(id)
		if t == nil {
			return "", false
		}
		switch t.Kind {
		case btf.KindConst, btf.KindVolatile, btf.KindRestrict, btf.KindTypeTag:
			id = t.Ref
			continue
		}
		return t.Name, false
	}
	return "", false
}

// canonicalCtxName is the uapi name of the context struct of a program type
// whose global functions may take it untagged, on every release that has
// global functions.
func canonicalCtxName(t progs.Type) string {
	switch t {
	case progs.TypeSocketFilter, progs.TypeSchedCLS, progs.TypeSchedACT, progs.TypeCgroupSKB,
		progs.TypeLWTIn, progs.TypeLWTOut, progs.TypeLWTXmit, progs.TypeLWTSeg6Local, progs.TypeSKSKB:
		return "__sk_buff"
	case progs.TypeXDP:
		return "xdp_md"
	}
	return ""
}

// taggedCtxNames are the pointee names that an argument tagged arg:ctx may
// have besides void, by program type.
func taggedCtxNames(t progs.Type) []string {
	switch t {
	case progs.TypeKprobe:
		return []string{"pt_regs", "bpf_user_pt_regs_t"}
	case progs.TypePerfEvent:
		return []string{"bpf_perf_event_data", "pt_regs", "bpf_user_pt_regs_t"}
	case progs.TypeRawTracepoint, progs.TypeRawTracepointWritable:
		return []string{"bpf_raw_tracepoint_args", "u64", "__u64"}
	case progs.TypeSyscall:
		// The oracle's syscall programs pass the context to functions that
		// take it as void *, as u64 * and as a pointer to an unrelated
		// struct. Only the types seen there are taken; other pointees are
		// not judged.
		return []string{"u64", "__u64", "whatever"}
	}
	if n := canonicalCtxName(t); n != "" {
		return []string{n}
	}
	return nil
}

// callGlobal runs a call of the global function gf: it checks the arguments
// and leaves an unknown scalar in R0, and queues the function for its own
// walk.
func (w *walker) callGlobal(st *verifierState, gf *globalFunc, pc int) error {
	if gf.err != nil {
		return gf.err
	}
	caller := st.cur()
	for i, k := range gf.params {
		reg := i + 1
		if err := st.checkRegRead(reg); err != nil {
			return err
		}
		r := &caller.Regs[reg]
		switch k.kind {
		case paramMem, paramMemNonNull:
			if err := w.globalMem(st, gf, i, k); err != nil {
				return err
			}
		case paramScalar:
			if r.Type != Scalar {
				return notImpl("a pointer passed as scalar argument %d of %s()", i, gf.name)
			}
		case paramCtx:
			if r.Type != PtrToCtx {
				return errf(KindHelper, "arg#%d expected pointer to ctx, but got %s", i, typeName(r))
			}
			if _, ok := r.Var.IsConst(); !ok {
				return errf(KindContext, "variable ctx access var_off=%s disallowed", r.Var.Var)
			}
			if v, _ := r.Var.IsConst(); r.Off != 0 || v != 0 {
				return errf(KindMemAccess, "dereference of modified ctx ptr R%d off=%d disallowed", reg, r.Off)
			}
		}
	}
	if w.g.legacyLoads[gf.sub] && st.inCallback() {
		// The function's implicit exit would leave the callback; the walk
		// refuses it on every release, as it does in the callback itself.
		return errf(KindOther, "cannot use BPF_LD_[ABS|IND] within callback")
	}
	if w.g.changesPkt[gf.sub] {
		// The function may change packet data, so the packet pointers of
		// every frame are stale once it returns. Linux checks this from
		// 6.6; older releases miss it, and the walk stays strict there.
		clearPacketPointers(st)
	}
	if gf.void && w.c.since(7, 1) {
		caller.Regs[0] = notInit()
	} else {
		caller.Regs[0] = unknownScalar()
	}
	for r := 1; r <= 5; r++ {
		caller.Regs[r] = notInit()
	}
	w.queueGlobal(gf)
	st.InsnIdx = pc + 1
	return nil
}

// globalMem checks argument i of a call of gf, which the function sees as
// memory of k.size bytes. The function may write that memory, whatever it does,
// so the caller has to be allowed to.
func (w *walker) globalMem(st *verifierState, gf *globalFunc, i int, k param) error {
	regno := i + 1
	r := &st.cur().Regs[regno]
	r.need()
	if v, ok := r.Var.IsConst(); ok && r.Type == Scalar && v == 0 {
		if k.kind == paramMem {
			return nil
		}
		if !w.c.since(7, 2) {
			// The kernel takes it, and the function faults.
			return notImpl("null for the arg:nonnull argument %d of %s() before Linux 7.2", i, gf.name)
		}
		return errf(KindHelper, "R%d is expected to be non-NULL", regno)
	}
	switch r.Type {
	case PtrToMapValueOrNull, PtrToMemOrNull:
		if k.kind == paramMemNonNull {
			return typeMismatch(regno, r, "fp, pkt, map_value, mem")
		}
		// The function checks it for null, so what counts is the memory.
		// The registers of the caller keep their type.
		if !isMapOfMaps(r.Map) {
			saved := *r
			defer func() { *r = saved }()
			if r.Type == PtrToMapValueOrNull {
				r.Type = PtrToMapValue
			} else {
				r.Type = PtrToMem
			}
		}
	case PtrToPacket, PtrToPacketMeta:
		if w.g.changesPkt[gf.sub] && w.c.since(7, 3) {
			return errf(KindHelper, "R%d is a packet pointer, but %s() may change packet data", regno, gf.name)
		}
		if err := w.checkPacket(regno, r, 0, k.size); err != nil {
			return err
		}
		// The function may write the memory. Before Linux 7.4 the kernel
		// did not ask whether the program may write packets.
		if w.c.since(7, 4) && packetReadOnly(w.p.Type) {
			return errf(KindMemAccess, errPacketAccess)
		}
		return nil
	case PtrToCtx:
		if p := w.p.Type; p != progs.TypeSchedCLS {
			return notImpl("the context of a %v program as memory argument %d of %s()", p, i, gf.name)
		}
	case PtrToMem:
		// A slice of a dynptr over packet data is packet data, too.
		if r.DynPkt && w.g.changesPkt[gf.sub] && w.c.since(7, 3) {
			return errf(KindHelper, "R%d is a packet pointer, but %s() may change packet data", regno, gf.name)
		}
	case PtrToStack, PtrToMapValue, Scalar, PtrToPacketEnd, ConstPtrToMap:
	default:
		return notImpl("%s as memory argument %d of %s()", typeName(r), i, gf.name)
	}
	if err := w.helperMem(st, regno, k.size, false); err != nil {
		return err
	}
	if !w.c.since(5, 16) {
		// Linux 5.15 only checks that the memory can be read.
		return nil
	}
	return w.helperMem(st, regno, k.size, true)
}

// queueGlobal adds gf to the functions that still need their own walk.
func (w *walker) queueGlobal(gf *globalFunc) {
	if !gf.queued {
		gf.queued = true
		w.globalQueue = append(w.globalQueue, gf)
	}
}

// runGlobals walks the queued global functions, each from the state its
// arguments give it. Before Linux 6.8 the kernel checks every global
// function, called or not.
func (w *walker) runGlobals() error {
	if !w.c.since(lazyGlobalsMajor, lazyGlobalsMinor) {
		starts := make([]int, 0, len(w.globals))
		for s := range w.globals {
			starts = append(starts, s)
		}
		slices.Sort(starts)
		for _, s := range starts {
			w.queueGlobal(w.globals[s])
		}
	}
	for len(w.globalQueue) > 0 {
		gf := w.globalQueue[0]
		w.globalQueue = w.globalQueue[1:]
		if gf.err != nil {
			return gf.err
		}
		init := newVerifierState(w.lim.stack, !w.c.privileged)
		f := newFuncState(0, -1, gf.sub, w.lim.stack, !w.c.privileged)
		init.Frames[0] = f
		for i, k := range gf.params {
			switch k.kind {
			case paramMem, paramMemNonNull:
				r := newPtr(PtrToMem, 0)
				if k.kind == paramMem {
					r.Type = PtrToMemOrNull
				}
				r.ID, r.MemSize = w.newID(), k.size
				f.Regs[i+1] = r
			case paramScalar:
				f.Regs[i+1] = unknownScalar()
			case paramCtx:
				f.Regs[i+1] = newPtr(PtrToCtx, 0)
			}
		}
		init.InsnIdx = gf.start
		w.root = gf
		if err := w.walkFrom(init); err != nil {
			return err
		}
	}
	w.root = nil
	return nil
}

// exitGlobal checks the return of a global function at the end of its own
// walk: R0 must hold a scalar, unless the function returns nothing (Linux
// 7.1 on).
func (w *walker) exitGlobal(st *verifierState) error {
	gf := w.root
	if gf.void && w.c.since(7, 1) {
		return nil
	}
	if err := st.checkRegRead(0); err != nil {
		return err
	}
	if r := st.cur().Regs[0]; r.Type != Scalar {
		return errf(KindReturn, "At subprogram exit the register R0 is not a scalar value (%s)", typeName(&r))
	}
	return nil
}

// checkLeaves refuses a program with a subprogram that a tail call, LD_ABS or
// LD_IND can leave, unless its BTF says that it returns an integer. The kernel
// looks at the code of every subprogram, also one that no path reaches. Before
// Linux 5.10 a program with subprograms could have none of these at all, which
// the walk refuses where a path gets to one.
func (w *walker) checkLeaves() error {
	if !w.c.since(5, 10) {
		return nil
	}
	for sub, kind := range w.g.leaves {
		if sub == 0 || kind == 0 {
			continue
		}
		name := "tail_call"
		if kind&leaveLegacyLoad != 0 {
			name = "LD_ABS"
		}
		at := w.g.starts[sub]
		if len(w.p.FuncInfo) == 0 {
			return &Error{Insn: at, Kind: KindOther, Msg: name + " is not allowed in subprogs without BTF"}
		}
		// A subprogram whose type is not known is left to globalsOf.
		if scalar, known := w.returnsScalar(sub); known && !scalar {
			return &Error{Insn: at, Kind: KindOther, Msg: name + " is only allowed in functions that return 'int'."}
		}
	}
	return nil
}

// returnsScalar reports whether subprogram sub returns an integer of at most
// 64 bits or an enum, by its BTF. known is false when the program has no BTF for it.
func (w *walker) returnsScalar(sub int) (scalar, known bool) {
	if w.p.BTF == nil {
		return false, false
	}
	start := w.g.starts[sub]
	for _, fi := range w.p.FuncInfo {
		if int(fi.InsnOff) != start {
			continue
		}
		fn := w.p.BTF.Type(fi.TypeID)
		if fn == nil || fn.Kind != btf.KindFunc {
			return false, false
		}
		proto := w.p.BTF.Type(fn.Ref)
		if proto == nil || proto.Kind != btf.KindFuncProto {
			return false, false
		}
		ret := w.p.BTF.Strip(proto.Ref)
		if ret == nil {
			return false, false
		}
		switch ret.Kind {
		case btf.KindInt:
			return ret.Size <= 8, true
		case btf.KindEnum, btf.KindEnum64:
			return true, true
		}
		return false, true
	}
	return false, false
}
