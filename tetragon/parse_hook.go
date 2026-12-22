package tetragon

import (
	"fmt"
	"math"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Limits copied from Tetragon (pkg/sensors/tracing, pkg/api/tracingapi).
const (
	// maxHookArgs is EventConfigMaxArgs: the arguments of one hook
	// (api/tracingapi/client_kprobe.go).
	maxHookArgs = 5

	// maxAccessibleArgs is MaxAccessibleArgs: the highest argument index a
	// kprobe or a raw tracepoint can read, plus one.
	maxAccessibleArgs = 5

	// maxMessageLen is TpMaxMessageLen; longer messages are cut
	// (sensors/tracing/message.go).
	maxMessageLen = 256

	// minMessageLen is TpMinMessageLen: a one byte message is an error, an
	// empty one is not.
	minMessageLen = 2

	// maxTags is TpMaxTags (sensors/tracing/tags.go).
	maxTags = 16

	// minTagLen and maxTagLen are TpMinTagLen and TpMaxTagLen; longer tags
	// are cut.
	minTagLen = 2
	maxTagLen = 128

	// maxSizeArgIndex and maxSizeFromArgIndex are the largest values
	// getMetaValue accepts (sensors/tracing/args_linux.go).
	maxSizeArgIndex     = 15
	maxSizeFromArgIndex = 4
)

// tracepointName is the pattern the v1.8.0 CRD puts on subsystem and event.
var tracepointName = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_-]*$`)

// specCtx is the part of the spec hooks refer to.
type specCtx struct {
	// lists are the defined lists by name; the first of a name wins, as in
	// Tetragon's lookup.
	lists map[string]*List

	// enforcers is set when spec.enforcers is present.
	enforcers bool
}

// hooks reads one of the hook lists of the spec.
func (p *parser) hooks(n *yaml.Node, path string, kind HookKind, sc *specCtx) []*Hook {
	items, ok := p.sequence(n, path)
	if !ok {
		return nil
	}

	var out []*Hook

	for i, it := range items {
		ipath := at(path, i)

		var h *Hook

		switch kind {
		case HookKprobe:
			h = p.kprobe(it, ipath, i, sc)
		case HookLSM:
			h = p.lsmHook(it, ipath, i, sc)
		case HookUprobe:
			h = p.uprobe(it, ipath, i, sc)
		case HookUSDT:
			h = p.usdt(it, ipath, i, sc)
		default:
			h = p.tracepoint(it, ipath, i, sc)
		}

		if h != nil {
			out = append(out, h)
		}
	}

	return out
}

func (p *parser) kprobe(n *yaml.Node, path string, index int, sc *specCtx) *Hook {
	o := p.object(n, path, schemaKprobe)
	if o == nil {
		return nil
	}

	h := &Hook{Kind: HookKprobe, Index: index, Syscall: true, Pos: p.pos(o.node)}
	hc := &hookCtx{hook: h, path: path, spec: sc}

	var (
		returnArgNode *yaml.Node
		selectorsNode *yaml.Node
		returnPath    string
	)

	for _, e := range o.entries {
		if p.isNull(e.val) {
			continue
		}

		fpath := join(path, e.name)

		switch e.name {
		case "call":
			h.Call, _ = p.str(e.val, fpath)
		case "return":
			h.Return, _ = p.boolean(e.val, fpath)
		case "syscall":
			h.Syscall, _ = p.boolean(e.val, fpath)
		case "message":
			h.Message = p.message(e.val, fpath)
		case "args":
			h.Args = p.hookArgs(e.val, fpath, HookKprobe, false)
		case "data":
			p.data(h, e, fpath)
		case "returnArg":
			returnArgNode, returnPath = e.val, fpath
		case "returnArgAction":
			h.ReturnArgAction = p.returnArgAction(e.val, fpath)
		case "tags":
			h.Tags = p.tags(e.val, fpath)
		case "ignore":
			if io := p.object(e.val, fpath, schemaIgnore); io != nil {
				if ce, ok := io.get("callNotFound"); ok && !p.isNull(ce.val) {
					h.IgnoreCallNotFound, _ = p.boolean(ce.val, join(fpath, "callNotFound"))
				}
			}
		case "selectors":
			selectorsNode = e.val
		}
	}

	p.requireFields(o, path, "call")

	if len(h.Args) > maxHookArgs {
		p.errorf(CodeLimit, o.byName["args"].val, join(path, "args"), "a hook supports at most %d arguments, found %d", maxHookArgs, len(h.Args))
	}

	if returnArgNode != nil {
		h.ReturnArg = p.returnArg(returnArgNode, returnPath)
	}

	switch {
	case h.Return && h.ReturnArg == nil && returnArgNode == nil:
		p.errorf(CodeRequired, o.byName["return"].val, join(path, "returnArg"), "returnArg is required when return is true")
	case !h.Return && returnArgNode != nil:
		p.warnf(CodeStructure, p.resolve(returnArgNode), returnPath, "returnArg is ignored without return: true")
	}

	hc.returnArg = h.ReturnArg

	if cn, ok := o.get("call"); ok && h.Call != "" {
		p.expandCalls(h, p.resolve(cn.val), join(path, "call"), sc)
	}

	if selectorsNode != nil {
		h.Selectors = p.selectors(selectorsNode, join(path, "selectors"), hc)
	}

	return h
}

// lsmHook reads one entry of spec.lsmhooks. Its fields are those of
// LsmHookSpec: hook, message, args, selectors and tags. Arguments are read
// like a kprobe's.
func (p *parser) lsmHook(n *yaml.Node, path string, index int, sc *specCtx) *Hook {
	o := p.object(n, path, schemaLSM)
	if o == nil {
		return nil
	}

	h := &Hook{Kind: HookLSM, Index: index, Pos: p.pos(o.node)}
	hc := &hookCtx{hook: h, path: path, spec: sc}

	var selectorsNode *yaml.Node

	for _, e := range o.entries {
		if p.isNull(e.val) {
			continue
		}

		fpath := join(path, e.name)

		switch e.name {
		case "hook":
			h.Call, _ = p.str(e.val, fpath)
		case "message":
			h.Message = p.message(e.val, fpath)
		case "args":
			h.Args = p.hookArgs(e.val, fpath, HookLSM, false)
		case "tags":
			h.Tags = p.tags(e.val, fpath)
		case "selectors":
			selectorsNode = e.val
		}
	}

	p.requireFields(o, path, "hook")

	if len(h.Args) > maxHookArgs {
		p.errorf(CodeLimit, o.byName["args"].val, join(path, "args"), "a hook supports at most %d arguments, found %d", maxHookArgs, len(h.Args))
	}

	if h.Call != "" {
		h.Calls = []string{h.Call}
	}

	if selectorsNode != nil {
		h.Selectors = p.selectors(selectorsNode, join(path, "selectors"), hc)
	}

	return h
}

// uprobe reads one entry of spec.uprobes. Its fields are those of
// UProbeSpec: the path of the binary or library, the symbols, offsets or
// addresses inside it, and the message, args, return, selectors and tags of a
// kprobe. Arguments are read like a kprobe's.
func (p *parser) uprobe(n *yaml.Node, path string, index int, sc *specCtx) *Hook {
	o := p.object(n, path, schemaUprobe)
	if o == nil {
		return nil
	}

	h := &Hook{Kind: HookUprobe, Index: index, Pos: p.pos(o.node)}
	hc := &hookCtx{hook: h, path: path, spec: sc}

	var (
		returnArgNode *yaml.Node
		selectorsNode *yaml.Node
		returnPath    string
	)

	for _, e := range o.entries {
		if p.isNull(e.val) {
			continue
		}

		fpath := join(path, e.name)

		switch e.name {
		case "path":
			h.Path, _ = p.str(e.val, fpath)
		case "symbols":
			h.Symbols, _, _ = p.strings(e.val, fpath)
		case "offsets":
			h.Offsets = p.uint64s(e.val, fpath)
		case "addrs":
			h.Addrs = p.uint64s(e.val, fpath)
		case "refCtrOffsets":
			h.RefCtrOffsets = p.uint64s(e.val, fpath)
		case "return":
			h.Return, _ = p.boolean(e.val, fpath)
		case "message":
			h.Message = p.message(e.val, fpath)
		case "args":
			h.Args = p.hookArgs(e.val, fpath, HookUprobe, false)
		case "returnArg":
			returnArgNode, returnPath = e.val, fpath
		case "data":
			p.data(h, e, fpath)
		case "btfPath":
			p.str(e.val, fpath)
			p.notEvaluated(h, e, fpath, "an argument with resolve has the value the event gives it")
		case "binaryDigests":
			p.strings(e.val, fpath)
			p.notEvaluated(h, e, fpath, "Tetragon attaches the uprobe only when the digest of the binary is in the list")
		case "ignore":
			if io := p.object(e.val, fpath, schemaUprobeIgnore); io != nil {
				if de, ok := io.get("digestVerificationFailure"); ok && !p.isNull(de.val) {
					p.boolean(de.val, join(fpath, "digestVerificationFailure"))
				}
			}

			p.notEvaluated(h, e, fpath, "it decides what a failed check of binaryDigests does")
		case "tags":
			h.Tags = p.tags(e.val, fpath)
		case "selectors":
			selectorsNode = e.val
		}
	}

	p.requireFields(o, path, "path")

	if h.Path != "" && len(h.Symbols)+len(h.Offsets)+len(h.Addrs) == 0 {
		p.warnf(CodeRequired, o.node, path, "the uprobe has no symbols, offsets or addrs; there is nothing to attach to")
	}

	if len(h.RefCtrOffsets) > 0 && len(h.RefCtrOffsets) != len(h.Offsets) {
		p.warnf(CodeValue, o.byName["refCtrOffsets"].val, join(path, "refCtrOffsets"),
			"refCtrOffsets has %d entries but offsets has %d; give one reference counter offset per offset", len(h.RefCtrOffsets), len(h.Offsets))
	}

	if len(h.Args) > maxHookArgs {
		p.errorf(CodeLimit, o.byName["args"].val, join(path, "args"), "a hook supports at most %d arguments, found %d", maxHookArgs, len(h.Args))
	}

	if returnArgNode != nil {
		h.ReturnArg = p.returnArg(returnArgNode, returnPath)
	}

	switch {
	case h.Return && h.ReturnArg == nil && returnArgNode == nil:
		p.errorf(CodeRequired, o.byName["return"].val, join(path, "returnArg"), "returnArg is required when return is true")
	case !h.Return && returnArgNode != nil:
		p.warnf(CodeStructure, p.resolve(returnArgNode), returnPath, "returnArg is ignored without return: true")
	}

	hc.returnArg = h.ReturnArg

	if selectorsNode != nil {
		h.Selectors = p.selectors(selectorsNode, join(path, "selectors"), hc)
	}

	return h
}

// notEvaluated warns about a field of h that is read but has no part in a
// verdict, and lists it in h.
func (p *parser) notEvaluated(h *Hook, e entry, path, why string) {
	h.Unsupported = append(h.Unsupported, e.name)
	p.warnf(CodeUnsupported, p.resolve(e.val), path, "%s is not evaluated: %s", e.name, why)
}

// data reads the data field of a hook. Only matchData filters on it, and a
// selector with that is not evaluated.
func (p *parser) data(h *Hook, e entry, path string) {
	items, _ := p.sequence(e.val, path)
	for i, it := range items {
		p.object(it, at(path, i), schemaArg)
	}

	p.notEvaluated(h, e, path, "the data it adds to an event is left out")
}

// uint64s reads a list of unsigned 64-bit integers.
func (p *parser) uint64s(n *yaml.Node, path string) []uint64 {
	items, ok := p.sequence(n, path)
	if !ok {
		return nil
	}

	out := make([]uint64, 0, len(items))

	for i, it := range items {
		if v, ok := p.unsignedInteger(it, at(path, i), 64); ok {
			out = append(out, v)
		}
	}

	return out
}

// expandCalls fills Hook.Calls from the call, resolving a list: reference.
func (p *parser) expandCalls(h *Hook, n *yaml.Node, path string, sc *specCtx) {
	name, isList := strings.CutPrefix(h.Call, "list:")
	if !isList {
		h.Calls = []string{h.Call}

		return
	}

	l := sc.lists[name]
	if l == nil {
		p.errorf(CodeList, n, path, "list %q is not defined in spec.lists", name)

		return
	}

	switch l.Type {
	case "generated_syscalls", "generated_ftrace":
		h.Syscall = l.Type == "generated_syscalls"

		p.infof(CodeList, n, path, "list %q is generated by Tetragon when it loads the policy; its members are not known here", name)
	case "syscalls":
		h.Syscall = true
		h.Calls = append([]string(nil), l.Values...)
	default:
		h.Calls = append([]string(nil), l.Values...)
	}
}

func (p *parser) tracepoint(n *yaml.Node, path string, index int, sc *specCtx) *Hook {
	o := p.object(n, path, schemaTracepoint)
	if o == nil {
		return nil
	}

	h := &Hook{Kind: HookTracepoint, Index: index, Pos: p.pos(o.node)}
	hc := &hookCtx{hook: h, path: path, spec: sc}

	var selectorsNode *yaml.Node

	for _, e := range o.entries {
		if p.isNull(e.val) {
			continue
		}

		fpath := join(path, e.name)

		switch e.name {
		case "subsystem":
			h.Subsystem = p.tracepointName(e.val, fpath)
		case "event":
			h.Event = p.tracepointName(e.val, fpath)
		case "raw":
			h.Raw, _ = p.boolean(e.val, fpath)
		case "message":
			h.Message = p.message(e.val, fpath)
		case "tags":
			h.Tags = p.tags(e.val, fpath)
		case "selectors":
			selectorsNode = e.val
		}
	}

	// The raw flag decides how argument indexes are bounded.
	if e, ok := o.get("args"); ok && !p.isNull(e.val) {
		h.Args = p.hookArgs(e.val, join(path, "args"), HookTracepoint, h.Raw)

		if len(h.Args) > maxHookArgs {
			p.errorf(CodeLimit, p.resolve(e.val), join(path, "args"), "a hook supports at most %d arguments, found %d", maxHookArgs, len(h.Args))
		}
	}

	p.requireFields(o, path, "subsystem", "event")

	if selectorsNode != nil {
		h.Selectors = p.selectors(selectorsNode, join(path, "selectors"), hc)
	}

	return h
}

// tracepointName reads a subsystem or event name. The v1.8.0 CRD constrains
// it; v1.7.1 does not.
func (p *parser) tracepointName(n *yaml.Node, path string) string {
	s, ok := p.str(n, path)
	if !ok {
		return ""
	}

	if p.limits.tracepointNamePattern && !tracepointName.MatchString(s) {
		p.errorf(CodeValue, p.resolve(n), path, "%q is not a valid tracepoint name; it must match %s", s, tracepointName)
	}

	return s
}

// message reads a message. Tetragon cuts messages above 256 bytes and
// rejects a single byte.
func (p *parser) message(n *yaml.Node, path string) string {
	s, ok := p.str(n, path)
	if !ok {
		return ""
	}

	switch {
	case len(s) > maxMessageLen:
		p.warnf(CodeLimit, p.resolve(n), path, "message is %d bytes long; Tetragon cuts it to %d", len(s), maxMessageLen)
	case len(s) > 0 && len(s) < minMessageLen:
		p.errorf(CodeValue, p.resolve(n), path, "message is too short; use at least %d characters or leave it out", minMessageLen)
	}

	return s
}

// tags reads the tags of a hook.
func (p *parser) tags(n *yaml.Node, path string) []string {
	tags, nodes, ok := p.strings(n, path)
	if !ok {
		return nil
	}

	if len(tags) > maxTags {
		p.errorf(CodeLimit, p.resolve(n), path, "a hook supports at most %d tags, found %d", maxTags, len(tags))
	}

	for i, t := range tags {
		switch {
		case len(t) < minTagLen:
			p.errorf(CodeValue, nodes[i], at(path, i), "tag %q is too short; use at least %d characters", t, minTagLen)
		case len(t) > maxTagLen:
			p.warnf(CodeLimit, nodes[i], at(path, i), "tag is %d bytes long; Tetragon cuts it to %d", len(t), maxTagLen)
		}
	}

	return tags
}

// returnArgAction reads returnArgAction: TrackSock or UntrackSock
// (sensors/tracing/generickprobe.go). Tetragon v1.7.0 also takes Post, which
// v1.7.1 removed.
func (p *parser) returnArgAction(n *yaml.Node, path string) string {
	s, ok := p.str(n, path)
	if !ok {
		return ""
	}

	switch strings.ToLower(s) {
	case "tracksock":
		return string(ActionTrackSock)
	case "untracksock":
		return string(ActionUntrackSock)
	case "post":
		if p.rel == relV170 {
			p.warnf(CodeAction, p.resolve(n), path, "returnArgAction: Post is removed in Tetragon v1.7.1 and later; omit it or use TrackSock or UntrackSock")

			return string(ActionPost)
		}
	}

	if def, ok := actionByLower[strings.ToLower(s)]; ok && def.in&p.rel != 0 {
		p.errorf(CodeAction, p.resolve(n), path, "returnArgAction %q is not supported; omit it or use TrackSock or UntrackSock", s)
	} else {
		p.errorf(CodeAction, p.resolve(n), path, "unknown returnArgAction %q; use TrackSock or UntrackSock", s)
	}

	return ""
}

// hookArgs reads the args of a hook. raw marks a raw tracepoint, whose
// argument indexes are bounded.
func (p *parser) hookArgs(n *yaml.Node, path string, kind HookKind, raw bool) []Arg {
	items, ok := p.sequence(n, path)
	if !ok {
		return nil
	}

	var out []Arg

	for i, it := range items {
		ipath := at(path, i)

		o := p.object(it, ipath, schemaArg)
		if o == nil {
			continue
		}

		if a, ok := p.arg(o, ipath, kind, raw); ok {
			out = append(out, a)
		}
	}

	return out
}

// arg reads one argument entry.
func (p *parser) arg(o *object, path string, kind HookKind, raw bool) (Arg, bool) {
	a := Arg{Pos: p.pos(o.node)}
	good := p.requireFields(o, path, "index")

	var typeNode *yaml.Node

	for _, e := range o.entries {
		if p.isNull(e.val) {
			continue
		}

		fpath := join(path, e.name)

		switch e.name {
		case "index":
			v, ok := p.integer(e.val, fpath, 0, math.MaxInt32)
			a.Index, good = uint32(v), good && ok
		case "type":
			var ok bool

			a.Type, ok = p.str(e.val, fpath)
			good = good && ok
			typeNode = e.val
		case "label":
			a.Label, _ = p.str(e.val, fpath)
		case "resolve":
			a.Resolve, _ = p.str(e.val, fpath)
		case "source":
			a.Source, _ = p.str(e.val, fpath)
		case "btfType":
			a.BTFType, _ = p.str(e.val, fpath)
		case "btfTypeModule":
			a.BTFTypeModule, _ = p.str(e.val, fpath)
		case "returnCopy":
			a.ReturnCopy, _ = p.boolean(e.val, fpath)
		case "maxData":
			a.MaxData, _ = p.boolean(e.val, fpath)
		case "sizeArgIndex":
			v, ok := p.integer(e.val, fpath, 0, math.MaxInt32)
			if ok && v > maxSizeArgIndex {
				p.errorf(CodeValue, p.resolve(e.val), fpath, "sizeArgIndex %d is invalid: Tetragon accepts at most %d", v, maxSizeArgIndex)

				ok = false
			}

			a.SizeArgIndex, good = uint32(v), good && ok
		case "sizeFromArgIndex":
			v, ok := p.integer(e.val, fpath, 0, math.MaxInt32)
			if ok && v > maxSizeFromArgIndex {
				p.errorf(CodeValue, p.resolve(e.val), fpath, "sizeFromArgIndex %d is invalid: Tetragon accepts at most %d", v, maxSizeFromArgIndex)

				ok = false
			}

			// Tetragon encodes the new field as the old one plus one, and
			// lets it win over sizeArgIndex.
			a.SizeArgIndex, good = uint32(v)+1, good && ok
		}
	}

	if a.Source != "" && kind != HookTracepoint {
		p.errorf(CodeValue, o.byName["source"].val, join(path, "source"),
			"a standard argument cannot have a source (%q); sources belong to data entries", a.Source)

		good = false
	}

	if a.MaxData && a.Type != "char_buf" {
		p.warnf(CodeValue, o.byName["maxData"].val, join(path, "maxData"), "maxData is ignored for types other than char_buf")
	}

	if !p.checkArgType(&a, o, typeNode, path, kind) {
		good = false
	}

	if kind == HookUSDT && a.Index >= maxUSDTArgs {
		p.errorf(CodeArgIndex, o.byName["index"].val, join(path, "index"),
			"argument index %d is out of bounds: Tetragon reads at most %d arguments of a USDT probe", a.Index, maxUSDTArgs)

		good = false
	}

	if a.Index >= maxAccessibleArgs && kind != HookUSDT && (kind != HookTracepoint || raw) {
		p.errorf(CodeArgIndex, o.byName["index"].val, join(path, "index"),
			"argument index %d is out of bounds: a %s can read indexes 0 to %d", a.Index, hookNoun(kind, raw), maxAccessibleArgs-1)

		good = false
	}

	return a, good
}

func hookNoun(kind HookKind, raw bool) string {
	switch {
	case kind == HookTracepoint && raw:
		return "raw tracepoint"
	case kind == HookTracepoint:
		return "tracepoint"
	case kind == HookLSM:
		return "LSM hook"
	case kind == HookUprobe:
		return "uprobe"
	case kind == HookUSDT:
		return "USDT probe"
	}

	return "kprobe"
}

// checkArgType validates an argument type. A kprobe needs an explicit type:
// the CRD default "auto" and syscall64 are rejected for kprobes. On a USDT
// probe "auto" loads.
func (p *parser) checkArgType(a *Arg, o *object, typeNode *yaml.Node, path string, kind HookKind) bool {
	tpath := join(path, "type")
	nd := o.node

	if typeNode != nil {
		nd = p.resolve(typeNode)
	}

	if _, ok := argTypes[a.Type]; !ok && a.Type != "" {
		msg := fmt.Sprintf("unknown argument type %q", a.Type)

		if near := closest(a.Type, argTypeNames); near != "" {
			msg += fmt.Sprintf("; did you mean %q?", near)
		} else {
			msg += "; use one of " + strings.Join(argTypeNames, ", ")
		}

		p.errorf(CodeArgType, nd, tpath, "%s", msg)

		return false
	}

	if kind == HookTracepoint {
		return true
	}

	switch a.Type {
	case "", "auto":
		if kind == HookLSM && a.Resolve != "" {
			// validateLsmArg accepts an unknown type when resolve is set.
			return true
		}

		if kind == HookUSDT {
			if a.Resolve == "" {
				p.warnf(CodeArgType, nd, tpath, "Tetragon does not read an argument of a USDT probe without a type, and leaves it out of the event: name the type")
			}

			return true
		}

		p.errorf(CodeArgType, nd, tpath, "type %q is invalid for %ss: name the type of the argument (the CRD default is auto)", "auto", hookNoun(kind, false))

		return false
	case "syscall64":
		p.errorf(CodeArgType, nd, tpath, "type %q is invalid for %ss; it belongs to raw tracepoints", a.Type, hookNoun(kind, false))

		return false
	}

	return true
}

// returnArg reads returnArg. Its type must be an explicit one
// (sensors/tracing/generickprobe.go).
func (p *parser) returnArg(n *yaml.Node, path string) *Arg {
	o := p.object(n, path, schemaArg)
	if o == nil {
		return nil
	}

	a, ok := p.arg(o, path, HookTracepoint, false)
	if !ok {
		return nil
	}

	if a.Type == "" || a.Type == "auto" {
		p.errorf(CodeArgType, o.node, join(path, "type"), "returnArg needs an explicit type; auto is not supported")

		return nil
	}

	return &a
}
