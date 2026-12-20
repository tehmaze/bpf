package bpfpolicy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"github.com/tehmaze/bpf/tracingpolicy"
)

// Sizes and limits of the selector encoding that the generic kprobe programs
// read.
const (
	// filterSize is the size of the selector buffer, the value of the
	// filter_map.
	filterSize = 4096

	// maxSelectors is the number of selectors a hook can have; the
	// matchBinaries maps have twice as many slots, the upper half for
	// matchParentBinaries.
	maxSelectors = 5

	// binaryPathLen is the size of a path in the matchBinaries maps and the
	// execve map.
	binaryPathLen = 256

	// prefixLen and postfixLen are the sizes of the data of an LPM trie key
	// for string prefix and postfix filters.
	prefixLen  = 256
	postfixLen = 128

	// invalidMBSet marks a matchBinaries selector without followChildren.
	invalidMBSet = ^uint32(0)
)

// Operators as the selector buffer and the options of matchBinaries encode
// them.
const (
	opGT         = 1
	opLT         = 2
	opEQ         = 3
	opNEQ        = 4
	opIn         = 5
	opNotIn      = 6
	opPrefix     = 8
	opPostfix    = 9
	opMask       = 12
	opNotPrefix  = 26
	opNotPostfix = 27
)

var operators = map[tracingpolicy.Operator]uint32{
	tracingpolicy.OpIn:         opIn,
	tracingpolicy.OpNotIn:      opNotIn,
	tracingpolicy.OpPrefix:     opPrefix,
	tracingpolicy.OpNotPrefix:  opNotPrefix,
	tracingpolicy.OpPostfix:    opPostfix,
	tracingpolicy.OpNotPostfix: opNotPostfix,
}

// Action numbers of the selector encoding.
const (
	actionPost    = 0
	actionSigkill = 2
	actionNoPost  = 8
	actionSignal  = 9
	actionOver    = 4
)

// Argument types of the kernel side, by the names a policy gives them.
const (
	typeInt    = 1
	typeString = 6
	typeFile   = 16
	typePath   = 15
)

var argTypes = map[string]int32{
	"int":    typeInt,
	"string": typeString,
	"file":   typeFile,
	"path":   typePath,
}

// ErrUnsupported is wrapped by the errors for policy features the encoder
// does not produce yet.
var ErrUnsupported = errors.New("bpfpolicy: not supported")

func unsupported(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrUnsupported, fmt.Sprintf(format, args...))
}

// buf is a selector buffer under construction.
type buf struct{ b []byte }

func (w *buf) u32(v uint32) { w.b = binary.LittleEndian.AppendUint32(w.b, v) }

// skip reserves a length field and returns its offset.
func (w *buf) skip() int {
	off := len(w.b)
	w.u32(0)
	return off
}

// close fills the length field at off with the bytes written since, the
// field included.
func (w *buf) close(off int) {
	binary.LittleEndian.PutUint32(w.b[off:], uint32(len(w.b)-off))
}

func (w *buf) put(off int, v uint32) {
	binary.LittleEndian.PutUint32(w.b[off:], v)
}

// binarySel is the entry of a selector in tg_mb_sel_opts.
type binarySel struct {
	op, mapID, mbset uint32
}

// lpmPrefix is a key of the string prefix maps, lpmPostfix of the postfix
// maps: the length in bits and the data, the postfix reversed.
type (
	lpmPrefix struct {
		bits uint32
		data [prefixLen]byte
	}
	lpmPostfix struct {
		bits uint32
		data [postfixLen]byte
	}
)

// Hook is what the sensor loads into the maps for one kprobe hook.
type Hook struct {
	// Selectors is the selector buffer, the value of filter_map key 0.
	Selectors []byte

	// Args describes the arguments, by position, for the event_config.
	Args []HookArg

	// Syscall is set for a hook on a system call.
	Syscall bool

	// Binaries is the tg_mb_sel_opts entry by key: the selector index, plus
	// maxSelectors for matchParentBinaries.
	Binaries map[uint32]binarySel

	// BinaryPaths are the paths of the In and NotIn operators by key.
	BinaryPaths map[uint32][][binaryPathLen]byte

	// Prefixes and Postfixes are the contents of the inner maps of
	// string_prefix_maps and string_postfix_maps, by map ID.
	Prefixes  [][]lpmPrefix
	Postfixes [][]lpmPostfix

	// Features are the bits of FEATURE_MASK the policy needs.
	Features uint32

	// Mode is the value of policy_conf, ModeEnforce when it is not set.
	Mode uint8
}

// Modes of a policy, the values of the policy_conf map: whether the
// enforcement actions act.
const (
	ModeEnforce = 0
	ModeMonitor = 1
)

// PolicyMode returns the mode of the policy option policy-mode, ModeEnforce
// without one.
func PolicyMode(p *tracingpolicy.Policy) uint8 {
	for _, o := range p.Spec.Options {
		if o.Name == "policy-mode" && (o.Value == "monitor" || o.Value == "monitor_only") {
			return ModeMonitor
		}
	}
	return ModeEnforce
}

// HookArg is one argument as the event_config holds it.
type HookArg struct {
	// Type is the kernel type number, Index the position in the function's
	// arguments.
	Type  int32
	Meta  uint32
	Index int32
}

// Feature bits of FEATURE_MASK, which switch code of the programs on.
const (
	featMatchPIDs = 1 << iota
	_
	featMatchNamespaces
	featMatchCapabilities
	featMatchNamespaceChanges
	featMatchCapabilityChanges
	featMatchBinaries
	featMatchParentBinaries
	featMatchCmdArgs
	featMatchWorkloads
	featMatchUserCallers
	featMatchCEL
	featMatchArgFilters
	featMatchStates
)

// Encode makes the state the sensor builds for a kprobe hook: the selector
// buffer and the maps it refers to, and the arguments.
func Encode(h *tracingpolicy.Hook) (*Hook, error) {
	if h.Kind != tracingpolicy.HookKprobe {
		return nil, unsupported("hook kind %s", h.Kind)
	}
	if h.Return || h.ReturnArg != nil {
		return nil, unsupported("return probes")
	}
	if len(h.Selectors) > maxSelectors {
		return nil, fmt.Errorf("bpfpolicy: %d selectors, at most %d", len(h.Selectors), maxSelectors)
	}
	out := &Hook{
		Syscall:     h.Syscall,
		Binaries:    map[uint32]binarySel{},
		BinaryPaths: map[uint32][][binaryPathLen]byte{},
	}
	for _, a := range h.Args {
		ty, ok := argTypes[a.Type]
		if !ok {
			return nil, unsupported("argument type %q", a.Type)
		}
		if a.Resolve != "" || a.Source != "" || a.SizeArgIndex != 0 || a.ReturnCopy || a.MaxData {
			return nil, unsupported("argument options on %q", a.Type)
		}
		out.Args = append(out.Args, HookArg{Type: ty, Index: int32(a.Index)})
	}

	var w buf
	w.u32(uint32(len(h.Selectors)))
	offs := make([]int, len(h.Selectors))
	for i := range h.Selectors {
		offs[i] = w.skip()
	}
	for i, s := range h.Selectors {
		w.close(offs[i])
		sel := w.skip()
		if err := out.selector(&w, h, s, i); err != nil {
			return nil, fmt.Errorf("selector %d: %w", i, err)
		}
		w.close(sel)
	}
	if len(w.b) > filterSize {
		return nil, fmt.Errorf("bpfpolicy: the selectors take %d bytes, the buffer has %d", len(w.b), filterSize)
	}
	out.Selectors = make([]byte, filterSize)
	copy(out.Selectors, w.b)
	return out, nil
}

// selector writes one selector in the order the programs read its sections.
func (o *Hook) selector(w *buf, h *tracingpolicy.Hook, s *tracingpolicy.Selector, idx int) error {
	if len(s.Unsupported) > 0 {
		return unsupported("%s", strings.Join(s.Unsupported, ", "))
	}
	if len(s.MatchPIDs) > 0 || len(s.MatchNamespaces) > 0 || len(s.MatchCapabilities) > 0 ||
		len(s.MatchNamespaceChanges) > 0 || len(s.MatchCapabilityChanges) > 0 ||
		len(s.MatchParentBinaries) > 0 || len(s.MatchReturnArgs) > 0 || len(s.MatchReturnActions) > 0 {
		return unsupported("process filters other than matchBinaries")
	}

	// matchPIDs, matchNamespaces, matchCapabilities, matchNamespaceChanges,
	// matchCapabilityChanges and matchStates: empty sections.
	for range 6 {
		w.close(w.skip())
	}

	if err := o.matchBinaries(s, idx); err != nil {
		return err
	}

	// matchCmdArgs: a length and five offsets, all zero.
	cmd := w.skip()
	for range 5 {
		w.u32(0)
	}
	w.close(cmd)

	// matchUserCallers: the length of the section and of the build IDs.
	callers := w.skip()
	ids := w.skip()
	w.close(ids)
	w.close(callers)

	if err := o.matchArgs(w, h, s); err != nil {
		return err
	}
	return o.matchActions(w, s)
}

func (o *Hook) matchBinaries(s *tracingpolicy.Selector, idx int) error {
	if len(s.MatchBinaries) > 1 {
		return errors.New("only a single matchBinaries per selector")
	}
	for _, b := range s.MatchBinaries {
		if len(b.Values) == 0 {
			continue
		}
		if b.FollowChildren {
			return unsupported("followChildren")
		}
		op, ok := operators[b.Operator]
		if !ok {
			return unsupported("matchBinaries operator %s", b.Operator)
		}
		sel := binarySel{op: op, mbset: invalidMBSet}
		key := uint32(idx)
		switch b.Operator {
		case tracingpolicy.OpIn, tracingpolicy.OpNotIn:
			for _, v := range b.Values {
				if len(v) > binaryPathLen-1 {
					return fmt.Errorf("binary %q is longer than %d", v, binaryPathLen-1)
				}
				var p [binaryPathLen]byte
				copy(p[:], v)
				o.BinaryPaths[key] = append(o.BinaryPaths[key], p)
			}
		case tracingpolicy.OpPrefix, tracingpolicy.OpNotPrefix:
			id, err := o.prefixes(b.Values)
			if err != nil {
				return err
			}
			sel.mapID = id
		case tracingpolicy.OpPostfix, tracingpolicy.OpNotPostfix:
			id, err := o.postfixes(b.Values)
			if err != nil {
				return err
			}
			sel.mapID = id
		}
		o.Binaries[key] = sel
		o.Features |= featMatchBinaries
	}
	return nil
}

func (o *Hook) prefixes(values []string) (uint32, error) {
	var m []lpmPrefix
	for _, v := range values {
		if len(v) > prefixLen {
			return 0, fmt.Errorf("prefix %q is longer than %d", v, prefixLen)
		}
		k := lpmPrefix{bits: uint32(len(v)) * 8}
		copy(k.data[:], v)
		m = append(m, k)
	}
	o.Prefixes = append(o.Prefixes, m)
	return uint32(len(o.Prefixes) - 1), nil
}

func (o *Hook) postfixes(values []string) (uint32, error) {
	var m []lpmPostfix
	for _, v := range values {
		// Trailing NULs of a string are dropped; the longest postfix the
		// programs can match is one byte less than the key holds.
		v = strings.TrimRight(v, "\x00")
		if v == "" || len(v) >= postfixLen {
			return 0, fmt.Errorf("postfix %q is empty or longer than %d", v, postfixLen-1)
		}
		k := lpmPostfix{bits: uint32(len(v)) * 8}
		for i := range len(v) {
			k.data[len(v)-1-i] = v[i]
		}
		m = append(m, k)
	}
	o.Postfixes = append(o.Postfixes, m)
	return uint32(len(o.Postfixes) - 1), nil
}

func (o *Hook) matchArgs(w *buf, h *tracingpolicy.Hook, s *tracingpolicy.Selector) error {
	if len(s.MatchArgs) > 5 {
		return errors.New("at most five matchArgs")
	}
	start := len(w.b)
	length := w.skip()
	var argOff [5]int
	for i := range argOff {
		argOff[i] = w.skip()
	}
	for i, f := range s.MatchArgs {
		w.put(argOff[i], uint32(len(w.b)-start))
		if err := o.matchArg(w, h, f); err != nil {
			return fmt.Errorf("matchArgs %d: %w", i, err)
		}
		o.Features |= featMatchArgFilters
	}
	w.close(length)
	return nil
}

func (o *Hook) matchArg(w *buf, h *tracingpolicy.Hook, f tracingpolicy.ArgFilter) error {
	pos := -1
	for i, a := range h.Args {
		if a.Index == f.Index {
			pos = i
			break
		}
	}
	if pos < 0 {
		return fmt.Errorf("no argument with index %d", f.Index)
	}
	ty := o.Args[pos].Type
	op, ok := operators[f.Operator]
	if !ok || ty != typeFile && ty != typePath && ty != typeString {
		return unsupported("operator %s on %s", f.Operator, h.Args[pos].Type)
	}
	w.u32(uint32(pos))
	w.u32(op)
	length := w.skip()
	w.u32(uint32(ty))
	switch f.Operator {
	case tracingpolicy.OpPrefix, tracingpolicy.OpNotPrefix:
		id, err := o.prefixes(f.Values)
		if err != nil {
			return err
		}
		w.u32(id)
	case tracingpolicy.OpPostfix, tracingpolicy.OpNotPostfix:
		id, err := o.postfixes(f.Values)
		if err != nil {
			return err
		}
		w.u32(id)
	default:
		return unsupported("operator %s", f.Operator)
	}
	w.close(length)
	return nil
}

func (o *Hook) matchActions(w *buf, s *tracingpolicy.Selector) error {
	if len(s.MatchActions) > 3 {
		return errors.New("at most three actions per selector")
	}
	start := w.skip()
	for _, a := range s.MatchActions {
		switch a.Name {
		case tracingpolicy.ActionPost:
			if a.RateLimit != "" || a.KernelStackTrace || a.UserStackTrace || a.ImaHash {
				return unsupported("options of Post")
			}
			w.u32(actionPost)
			for range 5 {
				w.u32(0) // rate limit, its scope, kernel and user stack, IMA hash
			}
		case tracingpolicy.ActionSigkill:
			w.u32(actionSigkill)
		case tracingpolicy.ActionNoPost:
			w.u32(actionNoPost)
		case tracingpolicy.ActionSignal:
			w.u32(actionSignal)
			w.u32(a.ArgSig)
		case tracingpolicy.ActionOverride:
			w.u32(actionOver)
			w.u32(uint32(a.ArgError))
		default:
			return unsupported("action %s", a.Name)
		}
	}
	w.close(start)
	return nil
}
