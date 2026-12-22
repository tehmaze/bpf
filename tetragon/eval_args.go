package tetragon

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// argClass groups argument types by how Tetragon compares them.
type argClass uint8

const (
	classUnknown argClass = iota
	classNum
	classString
	classBuf
	classPath
	classSock
	classSockaddrUn
	classAuto
)

var stringTypes = map[string]bool{"string": true, "filename": true, "net_device": true}

var bufTypes = map[string]bool{"char_buf": true, "char_iovec": true, "iov_iter": true, "const_buf": true}

var pathTypes = map[string]bool{"file": true, "path": true, "fd": true, "kiocb": true, "dentry": true, "linux_binprm": true}

var sockTypes = map[string]bool{"sock": true, "socket": true, "skb": true, "sockaddr": true}

func classify(typ string) argClass {
	if _, ok := numKinds[typ]; ok {
		return classNum
	}

	switch {
	case stringTypes[typ]:
		return classString
	case bufTypes[typ]:
		return classBuf
	case pathTypes[typ]:
		return classPath
	case sockTypes[typ]:
		return classSock
	case typ == "sockaddr_un":
		return classSockaddrUn
	case typ == "" || typ == "auto":
		return classAuto
	}

	return classUnknown
}

// cmp compares one observed value.
type cmp func(v *Value) outcome

// autoTypes are the types tried for an argument without one, as a
// tracepoint argument may be: the type comes from the event.
var autoTypes = []string{"int", "u32", "s64", "u64", "string", "char_buf", "file", "sock"}

// expandValues replaces "list:NAME" values of an InMap filter with the
// members of the list.
func expandValues(p *Policy, f ArgFilter) ([]string, error) {
	if f.Operator != OpInMap && f.Operator != OpNotInMap {
		return f.Values, nil
	}

	var out []string

	for _, v := range f.Values {
		name, ok := strings.CutPrefix(v, "list:")
		if !ok {
			out = append(out, v)

			continue
		}

		l := p.List(name)
		if l == nil {
			return nil, fmt.Errorf("list %q is not defined", name)
		}

		if !strings.EqualFold(l.Type, "syscalls") {
			return nil, fmt.Errorf("list %q has type %q: only syscalls lists can be used in InMap values", name, l.Type)
		}

		out = append(out, l.Values...)
	}

	return out, nil
}

// resolveArgs returns the positions in h.Args an argument filter reads.
func resolveArgs(h *Hook, f ArgFilter) ([]int, error) {
	if len(f.Args) > 0 {
		out := make([]int, len(f.Args))

		for i, a := range f.Args {
			if int(a) >= len(h.Args) {
				return nil, fmt.Errorf("args position %d: the hook has %d args", a, len(h.Args))
			}

			out[i] = int(a)
		}

		return out, nil
	}

	if h.Kind == HookTracepoint {
		// Tetragon rewrites a filter's index from the tracepoint format
		// index to the position, one argument at a time, so an index can be
		// rewritten twice. An index that matches no format index is already
		// taken as a position.
		idx := int(f.Index)

		for i, a := range h.Args {
			if idx == int(a.Index) {
				idx = i
			}
		}

		if idx >= len(h.Args) {
			return nil, fmt.Errorf("index %d matches no argument of the tracepoint", f.Index)
		}

		return []int{idx}, nil
	}

	for i, a := range h.Args {
		if a.Index == f.Index {
			return []int{i}, nil
		}
	}

	return nil, fmt.Errorf("index %d matches no argument of the hook", f.Index)
}

// compileArgFilter compiles one matchArgs or matchReturnArgs entry.
//
// socks says what the socket filters of the hooks share under kprobe-multi,
// and sel is the index of the selector of the filter; socks is nil for a
// policy that has none to share.
func compileArgFilter(p *Policy, h *Hook, base, field string, j int, f ArgFilter, ret bool, shared *sharedMaps, sel int) (*check, error) {
	path := fmt.Sprintf("%s.%s[%d]", base, field, j)

	values, err := expandValues(p, f)
	if err != nil {
		return nil, compileError(f.Pos, path, "%v", err)
	}

	ck := &check{field: field, index: j, op: f.Operator, values: values, pos: f.Pos}

	if ret {
		if h.ReturnArg == nil {
			return nil, compileError(f.Pos, path, "the hook has no returnArg")
		}

		if f.Index != h.ReturnArg.Index {
			return nil, compileError(f.Pos, path, "index %d is not the index of returnArg (%d)", f.Index, h.ReturnArg.Index)
		}

		typ := h.ReturnArg.Type
		ck.arg = fmt.Sprintf("return (%s)", typ)

		fn, err := compileCmp(p, typ, f, values)
		if err != nil {
			return nil, compileError(f.Pos, path, "%v", err)
		}

		ck.run = func(c *evalCtx) outcome {
			if c.ev.Return == nil {
				return miss("(no return value)")
			}

			return fn(c.ev.Return)
		}

		return ck, nil
	}

	pos, err := resolveArgs(h, f)
	if err != nil {
		return nil, compileError(f.Pos, path, "%v", err)
	}

	a := h.Args[pos[0]]
	ck.arg = fmt.Sprintf("arg %d (%s)", a.Index, a.Type)

	if f.Operator == OpCapabilitiesGained {
		return compileCapGained(h, f, pos, ck, path)
	}

	fn, err := shared.compile(p, filterSite{h, sel, j}, a.Type, f, values)
	if err != nil {
		return nil, compileError(f.Pos, path, "%v", err)
	}

	ck.run = func(c *evalCtx) outcome {
		v := c.args[pos[0]]
		if v == nil {
			return miss("(not captured)")
		}

		return fn(v)
	}

	return ck, nil
}

// compileCapGained compiles CapabilitiesGained, which compares the two
// capability arguments a filter names.
func compileCapGained(h *Hook, f ArgFilter, pos []int, ck *check, path string) (*check, error) {
	if len(pos) != 2 {
		return nil, compileError(f.Pos, path, "CapabilitiesGained takes two args, the old and the new capability set")
	}

	for _, i := range pos {
		if classify(h.Args[i].Type) != classNum || numKinds[h.Args[i].Type].parse != parseCaps {
			return nil, compileError(f.Pos, path, "CapabilitiesGained needs capability arguments, not %q", h.Args[i].Type)
		}
	}

	ck.arg = fmt.Sprintf("args %d, %d", h.Args[pos[0]].Index, h.Args[pos[1]].Index)
	ck.run = func(c *evalCtx) outcome {
		o, n := c.args[pos[0]], c.args[pos[1]]
		if o == nil || n == nil {
			return miss("(not captured)")
		}

		oldMask, so, ok := capObs(h.Args[pos[0]].Type, o)
		newMask, sn, nk := capObs(h.Args[pos[1]].Type, n)

		oc := outcome{value: -1, observed: fmt.Sprintf("old %s, new %s", so, sn)}
		if !ok || !nk {
			oc.note = "the arguments are not capability sets"

			return oc
		}

		// The first argument is the old set and the second the new one: the
		// filter matches when the new set has a bit the old one lacks.
		oc.matched = newMask&^oldMask != 0

		return oc
	}

	return ck, nil
}

func capObs(typ string, v *Value) (mask uint64, shown string, ok bool) {
	o, shown, ok := numObserved(numKinds[typ], typ, v)

	return o.raw, shown, ok
}

func compileCmp(p *Policy, typ string, f ArgFilter, values []string) (cmp, error) {
	cls := classify(typ)
	op := f.Operator

	if (op == OpSubString || op == OpSubStringIgnCase) && cls != classString && cls != classBuf && cls != classPath && cls != classAuto {
		// Tetragon writes no values for SubString on other types, so the
		// filter never matches.
		return func(*Value) outcome {
			return outcome{value: -1, observed: "(not a string)", note: fmt.Sprintf("%s on a %q argument never matches", op, typ)}
		}, nil
	}

	switch cls {
	case classNum:
		return compileNumCmp(typ, op, values, p, nil)
	case classString, classBuf, classPath:
		return compileTextCmp(cls, typ, op, values, p.Release)
	case classSock:
		return compileSockCmp(typ, op, values, nil)
	case classSockaddrUn:
		if op == OpFamily {
			return compileSockCmp(typ, op, values, nil)
		}

		return compileTextCmp(classString, typ, op, values, p.Release)
	case classAuto:
		return compileAutoCmp(p, f, values)
	default:
		return func(*Value) outcome {
			return outcome{matched: true, value: -1, observed: "", note: fmt.Sprintf("Tetragon does not compare arguments of type %q: every value matches", typ)}
		}, nil
	}
}

// compileNumCmp compiles a numeric filter; adjust, when set, changes the plan
// and returns a note for the outcome.
func compileNumCmp(typ string, op Operator, values []string, p *Policy, adjust func(*numPlan) string) (cmp, error) {
	k := numKinds[typ]

	if k.parse == parseCaps && op == OpCapabilitiesGained {
		return nil, fmt.Errorf("CapabilitiesGained needs two args")
	}

	if len(values) > 0 && strings.HasPrefix(values[0], "list:") {
		return nil, fmt.Errorf("list values are for InMap only")
	}

	np, err := compileNum(k, op, values, p)
	if err != nil {
		return nil, err
	}

	if len(np.sys) > 0 && !k.syscall {
		return nil, fmt.Errorf("system call names are for syscall64 arguments")
	}

	note := ""
	if adjust != nil {
		note = adjust(np)
	}

	return func(v *Value) outcome {
		o, obs, ok := numObserved(k, typ, v)
		if !ok {
			return miss(fmt.Sprintf("(%s value expected, event has %s)", typ, v.Kind))
		}

		m, i := np.match(o)

		return outcome{matched: m, value: i, observed: obs, note: note}
	}, nil
}

func compileTextCmp(cls argClass, typ string, op Operator, values []string, rel Release) (cmp, error) {
	sc := strString

	switch cls {
	case classBuf:
		sc = strBuf
	case classPath:
		sc = strPath
	}

	if op == OpFileType || op == OpNotFileType {
		if cls != classPath {
			return nil, fmt.Errorf("operator %s needs a file or path argument", op)
		}
	}

	if op == OpSubString || op == OpSubStringIgnCase {
		if cls == classPath {
			// Tetragon 1.8 widened the types SubString works on; a path is
			// taken to be among them.
			sc = strPath
		}
	}

	sp, err := compileStr(sc, op, values, rel)
	if err != nil {
		return nil, err
	}

	return func(v *Value) outcome {
		s, ok := textOf(v)
		if !ok {
			return miss(fmt.Sprintf("(text expected, event has %s)", v.Kind))
		}

		okm, i, note := sp.match(s, v.Permission)

		return outcome{matched: okm, value: i, observed: fmtText(s), note: note}
	}, nil
}

// compileSockCmp compiles a socket filter; adjust, when set, changes the
// compiled plan.
func compileSockCmp(typ string, op Operator, values []string, adjust func(*sockPlan)) (cmp, error) {
	if typ == "sockaddr" {
		switch op {
		case OpDAddr, OpNotDAddr, OpDPort, OpNotDPort, OpDPortPriv, OpNotDPortPriv, OpProtocol, OpState:
			return nil, fmt.Errorf("sockaddr only supports saddr, sport and family operators")
		}
	}

	if typ == "sockaddr_un" && op != OpFamily {
		return nil, fmt.Errorf("sockaddr_un takes Family and the string operators")
	}

	if op == OpState && typ != "sock" && typ != "socket" {
		return nil, fmt.Errorf("the State operator applies to sock and socket arguments only")
	}

	sp, err := compileSock(op, values)
	if err != nil {
		return nil, err
	}

	if adjust != nil {
		adjust(sp)
	}

	return func(v *Value) outcome {
		if v.Kind != ValueSock || v.Sock == nil {
			return miss(fmt.Sprintf("(socket expected, event has %s)", v.Kind))
		}

		m, i, obs, note := sp.match(v.Sock)
		if obs == "" {
			obs = fmtSock(v.Sock)
		} else {
			obs += " [" + fmtSock(v.Sock) + "]"
		}

		return outcome{matched: m, value: i, observed: obs, note: note}
	}, nil
}

// autoCompileTypes are autoTypes and then every other numeric type name, as
// the export names the type of a tracepoint argument by its field, such as
// "long" for an int64 and "ulong" for a uint64, and autoType takes that name.
func autoCompileTypes() []string {
	types := slices.Clone(autoTypes)

	for _, t := range slices.Sorted(maps.Keys(numKinds)) {
		if !slices.Contains(types, t) {
			types = append(types, t)
		}
	}

	return types
}

// compileAutoCmp compiles a filter on an argument without a type for each
// type it can compile for, and picks one from the event.
func compileAutoCmp(p *Policy, f ArgFilter, values []string) (cmp, error) {
	byType := map[string]cmp{}

	var firstErr error

	for _, t := range autoCompileTypes() {
		fn, err := compileCmp(p, t, f, values)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}

			continue
		}

		byType[t] = fn
	}

	if len(byType) == 0 {
		return nil, firstErr
	}

	return func(v *Value) outcome {
		t := autoType(v)

		fn, ok := byType[t]
		if !ok {
			return miss(fmt.Sprintf("(the operator or values do not fit a %s argument)", t))
		}

		return fn(v)
	}, nil
}

// autoType names the type of an observed value of an untyped argument.
func autoType(v *Value) string {
	if _, ok := numKinds[v.Type]; ok {
		return v.Type
	}

	switch v.Kind {
	case ValueInt:
		return "s64"
	case ValueUint:
		return "u64"
	case ValueString:
		return "string"
	case ValueBytes:
		return "char_buf"
	case ValuePath:
		return "file"
	case ValueSock:
		return "sock"
	}

	return strconv.Quote(string(v.Kind))
}
