package bpfpolicy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strconv"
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

	// stringClasses is the number of size classes of the maps of the Equal
	// operator; stringKeyInc is the step of the sizes of the first six.
	stringClasses = 11
	stringKeyInc  = 24

	// maxMatchValues is the number of values of a numeric filter.
	maxMatchValues = 4

	// invalidMBSet marks a matchBinaries selector without followChildren.
	invalidMBSet = ^uint32(0)

	// noMap is the ID of a map that does not exist.
	noMap = ^uint32(0)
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
	tracingpolicy.OpIn:          opIn,
	tracingpolicy.OpNotIn:       opNotIn,
	tracingpolicy.OpPrefix:      opPrefix,
	tracingpolicy.OpNotPrefix:   opNotPrefix,
	tracingpolicy.OpPostfix:     opPostfix,
	tracingpolicy.OpNotPostfix:  opNotPostfix,
	tracingpolicy.OpEqual:       opEQ,
	tracingpolicy.OpNotEqual:    opNEQ,
	tracingpolicy.OpGreaterThan: opGT,
	tracingpolicy.OpLessThan:    opLT,
	tracingpolicy.OpMask:        opMask,
}

// Socket operators of the selector encoding, which the filters on a sock
// argument use.
var sockOperators = map[tracingpolicy.Operator]uint32{
	tracingpolicy.OpSAddr:        13,
	tracingpolicy.OpDAddr:        14,
	tracingpolicy.OpSPort:        15,
	tracingpolicy.OpDPort:        16,
	tracingpolicy.OpProtocol:     17,
	tracingpolicy.OpNotSPort:     18,
	tracingpolicy.OpNotDPort:     19,
	tracingpolicy.OpSPortPriv:    20,
	tracingpolicy.OpNotSPortPriv: 21,
	tracingpolicy.OpDPortPriv:    22,
	tracingpolicy.OpNotDPortPriv: 23,
	tracingpolicy.OpNotSAddr:     24,
	tracingpolicy.OpNotDAddr:     25,
	tracingpolicy.OpFamily:       28,
	tracingpolicy.OpState:        29,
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
	typeInt     = 1
	typeBuf     = 2
	typeSize    = 4
	typeString  = 6
	typeSock    = 7
	typeU32     = 13
	typePath    = 15
	typeFile    = 16
	typeNop     = -1
	typeUnset   = 0
	metaRetCopy = 1 << 4
)

var argTypes = map[string]int32{
	"int":      typeInt,
	"char_buf": typeBuf,
	"size_t":   typeSize,
	"string":   typeString,
	"sock":     typeSock,
	"uint32":   typeU32,
	"file":     typeFile,
	"path":     typePath,
	"nop":      typeNop,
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

	// Strings are the inner maps of string_maps_0 to string_maps_10 for
	// the Equal and NotEqual operators: by size class, the keys of each
	// inner map, which is identified by its position.
	Strings [stringClasses][][][]byte

	// ValueMaps are the inner maps of argfilter_maps by map ID: the numbers
	// that the port, protocol, family and state filters on a socket accept.
	ValueMaps [][]uint64

	// Addr4 and Addr6 are the inner maps of addr4lpm_maps and addr6lpm_maps
	// by map ID: the networks of the address filters on a socket, as the
	// keys of an LPM trie (the prefix length in bits, then the address).
	Addr4, Addr6 [][][]byte

	// Features are the bits of FEATURE_MASK the policy needs.
	Features uint32

	// Return is set for a hook with a return probe. ReturnArg is the type
	// of the return value in the event configuration, ReturnCopy the type
	// of the argument the return probe fills in, and ReturnSelectors the
	// selector buffer of the return program: the filters on the return
	// value and the return actions.
	Return          bool
	ReturnArg       int32
	ReturnCopy      int32
	ReturnSelectors []byte

	// ReturnFeatures are the bits of FEATURE_MASK of the return program.
	ReturnFeatures uint32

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
	_ = 1 << iota
	featMatchPIDs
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
	if h.ReturnArgAction != "" {
		return nil, unsupported("returnArgAction")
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
		if a.Resolve != "" || a.Source != "" || a.MaxData {
			return nil, unsupported("argument options on %q", a.Type)
		}
		if (a.SizeArgIndex != 0 || a.ReturnCopy) && ty != typeBuf {
			return nil, unsupported("buffer options on %q", a.Type)
		}
		meta := a.SizeArgIndex
		if a.ReturnCopy {
			meta |= metaRetCopy
			out.ReturnCopy = ty
		}
		out.Args = append(out.Args, HookArg{Type: ty, Meta: meta, Index: int32(a.Index)})
	}
	if out.ReturnCopy != 0 && !h.Return {
		return nil, unsupported("returnCopy without a return value")
	}
	if h.Return {
		if h.ReturnArg == nil || h.ReturnArg.Type != "int" {
			return nil, unsupported("return value of another type than int")
		}
		out.Return, out.ReturnArg = true, typeInt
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
	if h.Return {
		if err := out.returnSelectors(h); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// returnSelectors writes the selector buffer of the return program. For each
// selector it has the matchStates section, the matchCmdArgs section, the
// matchReturnArgs filters over the one return argument, and the
// matchReturnActions.
func (o *Hook) returnSelectors(h *tracingpolicy.Hook) error {
	arg := []HookArg{{Type: o.ReturnArg, Index: int32(h.ReturnArg.Index)}}
	var w buf
	w.u32(uint32(len(h.Selectors)))
	offs := make([]int, len(h.Selectors))
	for i := range h.Selectors {
		offs[i] = w.skip()
	}
	for i, s := range h.Selectors {
		w.close(offs[i])
		sel := w.skip()
		w.close(w.skip())
		cmd := w.skip()
		for range 5 {
			w.u32(0)
		}
		w.close(cmd)
		if err := o.matchFilters(&w, arg, []tracingpolicy.Arg{*h.ReturnArg}, s.MatchReturnArgs, &o.ReturnFeatures); err != nil {
			return fmt.Errorf("selector %d: %w", i, err)
		}
		if err := o.actions(&w, s.MatchReturnActions); err != nil {
			return fmt.Errorf("selector %d: %w", i, err)
		}
		w.close(sel)
	}
	if len(w.b) > filterSize {
		return fmt.Errorf("bpfpolicy: the return selectors take %d bytes, the buffer has %d", len(w.b), filterSize)
	}
	o.ReturnSelectors = make([]byte, filterSize)
	copy(o.ReturnSelectors, w.b)
	return nil
}

// selector writes one selector in the order the programs read its sections.
func (o *Hook) selector(w *buf, h *tracingpolicy.Hook, s *tracingpolicy.Selector, idx int) error {
	if len(s.Unsupported) > 0 {
		return unsupported("%s", strings.Join(s.Unsupported, ", "))
	}
	if len(s.MatchParentBinaries) > 0 {
		return unsupported("matchParentBinaries")
	}

	// matchPIDs, matchNamespaces, matchCapabilities, matchNamespaceChanges,
	// matchCapabilityChanges and matchStates.
	if err := o.matchPIDs(w, s.MatchPIDs); err != nil {
		return err
	}
	if err := o.matchNamespaces(w, s.MatchNamespaces); err != nil {
		return err
	}
	if err := o.matchCapabilities(w, s.MatchCapabilities, featMatchCapabilities); err != nil {
		return err
	}
	if err := o.matchNamespaceChanges(w, s.MatchNamespaceChanges); err != nil {
		return err
	}
	if err := o.matchCapabilities(w, s.MatchCapabilityChanges, featMatchCapabilityChanges); err != nil {
		return err
	}
	w.close(w.skip())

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

	if err := o.matchFilters(w, o.Args, h.Args, s.MatchArgs, &o.Features); err != nil {
		return err
	}
	return o.actions(w, s.MatchActions)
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

// matchFilters writes the argument filters of a selector: a length and the
// offsets of five filters, then the filters. args are the arguments the
// filters can name and targs their definitions; the feature bit of the
// filters is added to features.
func (o *Hook) matchFilters(w *buf, args []HookArg, targs []tracingpolicy.Arg, fs []tracingpolicy.ArgFilter, features *uint32) error {
	if len(fs) > 5 {
		return errors.New("at most five matchArgs")
	}
	start := len(w.b)
	length := w.skip()
	var argOff [5]int
	for i := range argOff {
		argOff[i] = w.skip()
	}
	for i, f := range fs {
		w.put(argOff[i], uint32(len(w.b)-start))
		if err := o.matchArg(w, args, targs, f); err != nil {
			return fmt.Errorf("matchArgs %d: %w", i, err)
		}
		*features |= featMatchArgFilters
	}
	w.close(length)
	return nil
}

func (o *Hook) matchArg(w *buf, args []HookArg, targs []tracingpolicy.Arg, f tracingpolicy.ArgFilter) error {
	pos := -1
	for i, a := range targs {
		if a.Index == f.Index {
			pos = i
			break
		}
	}
	if pos < 0 {
		return fmt.Errorf("no argument with index %d", f.Index)
	}
	ty := args[pos].Type
	if ty == typeSock {
		return o.matchSock(w, pos, f)
	}
	op, ok := operators[f.Operator]
	if !ok {
		return unsupported("operator %s on %s", f.Operator, targs[pos].Type)
	}
	stringy := ty == typeFile || ty == typePath || ty == typeString
	numeric := ty == typeInt || ty == typeU32
	switch {
	case stringy:
	case numeric && slices.Contains([]uint32{opEQ, opNEQ, opGT, opLT, opMask}, op):
	default:
		return unsupported("operator %s on %s", f.Operator, targs[pos].Type)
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
	case tracingpolicy.OpEqual, tracingpolicy.OpNotEqual:
		if !stringy {
			if err := intValues(w, f.Values, ty == typeU32); err != nil {
				return err
			}
			break
		}
		if err := o.strings(w, f.Values, ty == typeString); err != nil {
			return err
		}
	default:
		if err := intValues(w, f.Values, ty == typeU32); err != nil {
			return err
		}
	}
	w.close(length)
	return nil
}

// intValues writes the values of a filter on an int argument, one 32-bit
// number each.
func intValues(w *buf, values []string, unsigned bool) error {
	if len(values) > maxMatchValues {
		return fmt.Errorf("%d values, at most %d", len(values), maxMatchValues)
	}
	for _, v := range values {
		if unsigned {
			n, err := strconv.ParseUint(v, 0, 32)
			if err != nil {
				return fmt.Errorf("value %q: %w", v, err)
			}
			w.u32(uint32(n))
			continue
		}
		n, err := strconv.ParseInt(v, 0, 32)
		if err != nil {
			return fmt.Errorf("value %q: %w", v, err)
		}
		w.u32(uint32(n)) //nolint:gosec // the bits of the 32-bit number.
	}
	return nil
}

// stringSizes are the key sizes of the maps of the Equal operator by size
// class: a length byte and the string padded to a multiple of stringKeyInc
// for the first six, a 16-bit length and the string padded to 256, 512, 1024,
// 2048 or 4096 for the others.
var stringSizes = [stringClasses]int{25, 49, 73, 97, 121, 145, 258, 514, 1026, 2050, 4098}

// stringKey returns the key of value in the maps of the Equal operator and
// the size class it belongs to. A string argument loses the NULs at the end
// of the value.
func stringKey(v string, trimNUL bool) (class int, key []byte, err error) {
	if trimNUL {
		v = strings.TrimRight(v, "\x00")
	}
	n := len(v)
	if n > stringSizes[stringClasses-1]-2 {
		return 0, nil, fmt.Errorf("string of %d bytes is too long", n)
	}
	var padded int
	switch {
	case n <= 6*stringKeyInc:
		padded = (n/stringKeyInc + 1) * stringKeyInc
		if n != 0 && n%stringKeyInc == 0 {
			padded = n
		}
	case n <= 256:
		padded = 256
	case n <= 512:
		padded = 512
	case n <= 1024:
		padded = 1024
	case n <= 2048:
		padded = 2048
	default:
		padded = 4096
	}
	if padded <= 6*stringKeyInc {
		key = append([]byte{byte(n)}, make([]byte, padded)...)
		copy(key[1:], v)
	} else {
		key = append([]byte{byte(n), byte(n >> 8)}, make([]byte, padded)...)
		copy(key[2:], v)
	}
	class = slices.Index(stringSizes[:], len(key))
	if class < 0 {
		return 0, nil, fmt.Errorf("no size class for %d bytes", len(key))
	}
	return class, key, nil
}

// strings writes the maps of an Equal or NotEqual filter on a string, file
// or path: each size class that has a value gets an inner map of its own,
// and the filter holds the position of those, or all ones for a class
// without values.
func (o *Hook) strings(w *buf, values []string, trimNUL bool) error {
	var perClass [stringClasses][][]byte
	for _, v := range values {
		class, key, err := stringKey(v, trimNUL)
		if err != nil {
			return fmt.Errorf("value %q: %w", v, err)
		}
		perClass[class] = append(perClass[class], key)
	}
	for class, keys := range perClass {
		if len(keys) == 0 {
			w.u32(noMap)
			continue
		}
		w.u32(uint32(len(o.Strings[class])))
		o.Strings[class] = append(o.Strings[class], keys)
	}
	return nil
}

// actions writes the actions of a selector, matchActions or
// matchReturnActions.
func (o *Hook) actions(w *buf, list []tracingpolicy.Action) error {
	if len(list) > 3 {
		return errors.New("at most three actions per selector")
	}
	start := w.skip()
	for _, a := range list {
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

// Flags of a matchPIDs entry.
const (
	pidNamespacePID = 0x1
	pidFollowForks  = 0x2
)

func (o *Hook) matchPIDs(w *buf, fs []tracingpolicy.PIDFilter) error {
	sec := w.skip()
	for _, f := range fs {
		op, ok := operators[f.Operator]
		if !ok || len(f.Values) > maxMatchValues {
			return fmt.Errorf("matchPIDs operator %s with %d values", f.Operator, len(f.Values))
		}
		var flags uint32
		if f.IsNamespacePID {
			flags |= pidNamespacePID
		}
		if f.FollowForks {
			flags |= pidFollowForks
		}
		w.u32(op)
		w.u32(flags)
		w.u32(uint32(len(f.Values)))
		for _, v := range f.Values {
			w.u32(v)
		}
		o.Features |= featMatchPIDs
	}
	w.close(sec)
	return nil
}

// namespaceTypes are the namespace types of the filters, by lower case name,
// with their number in the selector encoding. The namespaces of the
// processes the model builds are those of the nsproxy of the task: the
// others are not modelled.
var namespaceTypes = map[string]uint32{
	"uts": 0, "ipc": 1, "mnt": 2, "pidforchildren": 4, "net": 5,
	"time": 6, "timeforchildren": 7, "cgroup": 8,
}

// NamespaceNames are the names of the namespaces of a process, in the order
// of the selector encoding.
var NamespaceNames = [...]string{"uts", "ipc", "mnt", "pid", "pid_for_children", "net", "time", "time_for_children", "cgroup", "user"}

// HostNamespaces are the inode numbers of the initial namespaces of the
// kernel the cases were recorded on, the ones "host_ns" stands for.
var HostNamespaces = map[string]uint32{
	"uts": 4026531838, "ipc": 4026531839, "mnt": 4026531841, "pid": 4026531836,
	"pid_for_children": 4026531836, "net": 4026531840, "time": 4026531834,
	"time_for_children": 4026531834, "cgroup": 4026531835, "user": 4026531837,
}

func (o *Hook) matchNamespaces(w *buf, fs []tracingpolicy.NamespaceFilter) error {
	sec := w.skip()
	for _, f := range fs {
		name := strings.ToLower(f.Namespace)
		ty, ok := namespaceTypes[name]
		op, opOK := operators[f.Operator]
		if !ok || !opOK || len(f.Values) > maxMatchValues {
			return unsupported("matchNamespaces %s %s", f.Namespace, f.Operator)
		}
		w.u32(ty)
		w.u32(op)
		w.u32(uint32(len(f.Values)))
		for _, v := range f.Values {
			if v == "host_ns" {
				w.u32(HostNamespaces[NamespaceNames[ty]])
				continue
			}
			n, err := strconv.ParseUint(v, 10, 32)
			if err != nil {
				return fmt.Errorf("matchNamespaces value %q: %w", v, err)
			}
			w.u32(uint32(n))
		}
		o.Features |= featMatchNamespaces
	}
	w.close(sec)
	return nil
}

func (o *Hook) matchNamespaceChanges(w *buf, fs []tracingpolicy.ChangesFilter) error {
	if len(fs) > 1 {
		return errors.New("only a single matchNamespaceChanges")
	}
	sec := w.skip()
	for _, f := range fs {
		op, ok := operators[f.Operator]
		if !ok {
			return fmt.Errorf("matchNamespaceChanges operator %s", f.Operator)
		}
		var mask uint32
		for _, v := range f.Values {
			ty, ok := namespaceTypes[strings.ToLower(v)]
			if !ok {
				return unsupported("matchNamespaceChanges %s", v)
			}
			mask |= 1 << ty
		}
		w.u32(op)
		w.u32(mask)
		o.Features |= featMatchNamespaceChanges
	}
	w.close(sec)
	return nil
}

// capabilityNames are the capabilities by number.
var capabilityNames = [...]string{
	"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_FOWNER", "CAP_FSETID", "CAP_KILL",
	"CAP_SETGID", "CAP_SETUID", "CAP_SETPCAP", "CAP_LINUX_IMMUTABLE", "CAP_NET_BIND_SERVICE",
	"CAP_NET_BROADCAST", "CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_IPC_LOCK", "CAP_IPC_OWNER",
	"CAP_SYS_MODULE", "CAP_SYS_RAWIO", "CAP_SYS_CHROOT", "CAP_SYS_PTRACE", "CAP_SYS_PACCT",
	"CAP_SYS_ADMIN", "CAP_SYS_BOOT", "CAP_SYS_NICE", "CAP_SYS_RESOURCE", "CAP_SYS_TIME",
	"CAP_SYS_TTY_CONFIG", "CAP_MKNOD", "CAP_LEASE", "CAP_AUDIT_WRITE", "CAP_AUDIT_CONTROL",
	"CAP_SETFCAP", "CAP_MAC_OVERRIDE", "CAP_MAC_ADMIN", "CAP_SYSLOG", "CAP_WAKE_ALARM",
	"CAP_BLOCK_SUSPEND", "CAP_AUDIT_READ", "CAP_PERFMON", "CAP_BPF", "CAP_CHECKPOINT_RESTORE",
}

// CapabilityMask returns the bit mask of capability names such as
// "CAP_SYS_ADMIN".
func CapabilityMask(names []string) (uint64, error) {
	var m uint64
	for _, n := range names {
		i := slices.Index(capabilityNames[:], strings.ToUpper(strings.TrimSpace(n)))
		if i < 0 {
			return 0, fmt.Errorf("unknown capability %q", n)
		}
		m |= 1 << i
	}
	return m, nil
}

// capabilityTypes are the numbers of the capability sets in the selector
// encoding.
var capabilityTypes = map[string]uint32{"permitted": 0, "effective": 1, "inheritable": 2}

func (o *Hook) matchCapabilities(w *buf, fs []tracingpolicy.CapabilityFilter, feature uint32) error {
	sec := w.skip()
	for _, f := range fs {
		ty, ok := capabilityTypes[strings.ToLower(f.Type)]
		op, opOK := operators[f.Operator]
		if !ok || !opOK {
			return fmt.Errorf("capability filter of type %q and operator %s", f.Type, f.Operator)
		}
		if f.IsNamespaceCapability {
			return unsupported("isNamespaceCapability")
		}
		mask, err := CapabilityMask(f.Values)
		if err != nil {
			return err
		}
		w.u32(ty)
		w.u32(op)
		w.u32(0)
		w.b = binary.LittleEndian.AppendUint64(w.b, mask)
		o.Features |= feature
	}
	w.close(sec)
	return nil
}

// matchSock writes a filter on a sock argument. The address filters hold the
// IDs of an IPv4 and an IPv6 map of networks, all ones for a family without
// a network; the port, protocol, family and state filters hold the ID of a
// map of numbers; the privileged port filters hold nothing.
func (o *Hook) matchSock(w *buf, pos int, f tracingpolicy.ArgFilter) error {
	op, ok := sockOperators[f.Operator]
	if !ok {
		return unsupported("operator %s on sock", f.Operator)
	}
	w.u32(uint32(pos))
	w.u32(op)
	length := w.skip()
	w.u32(typeSock)
	switch f.Operator {
	case tracingpolicy.OpSAddr, tracingpolicy.OpDAddr, tracingpolicy.OpNotSAddr, tracingpolicy.OpNotDAddr:
		v4, v6, err := o.networks(f.Values)
		if err != nil {
			return err
		}
		w.u32(v4)
		w.u32(v6)
	case tracingpolicy.OpSPortPriv, tracingpolicy.OpDPortPriv, tracingpolicy.OpNotSPortPriv, tracingpolicy.OpNotDPortPriv:
	default:
		id, err := o.numbers(f.Operator, f.Values)
		if err != nil {
			return err
		}
		w.u32(id)
	}
	w.close(length)
	return nil
}

// networks makes the maps of the networks of an address filter and returns
// their IDs.
func (o *Hook) networks(values []string) (v4, v6 uint32, err error) {
	var m4, m6 [][]byte
	for _, v := range values {
		a, bits, err := sockAddr(v)
		if err != nil {
			return 0, 0, fmt.Errorf("value %q: %w", v, err)
		}
		key := lpmKey(bits, a.AsSlice())
		if a.Is4() {
			m4 = append(m4, key)
		} else {
			m6 = append(m6, key)
		}
	}
	v4, v6 = noMap, noMap
	if len(m4) > 0 {
		o.Addr4 = append(o.Addr4, m4)
		v4 = uint32(len(o.Addr4) - 1) //nolint:gosec // a small count.
	}
	if len(m6) > 0 {
		o.Addr6 = append(o.Addr6, m6)
		v6 = uint32(len(o.Addr6) - 1) //nolint:gosec // a small count.
	}
	return v4, v6, nil
}

// maxRange is the most numbers a range of a filter can expand to; the
// sensor puts every number of a range in a map.
const maxRange = 1 << 20

// numbers makes the map of the numbers of a port, protocol, family or state
// filter and returns its ID. A value is a number or a range "low:high"; a
// lone Protocol, Family or State value can be a name.
func (o *Hook) numbers(op tracingpolicy.Operator, values []string) (uint32, error) {
	var set []uint64
	seen := map[uint64]bool{}
	for _, v := range values {
		lo, hi, isRange := strings.Cut(v, ":")
		if !isRange {
			hi = lo
			if t := nameTable(op); t != nil {
				if n, ok := numberOf(t, v); ok {
					lo, hi = strconv.FormatUint(n, 10), strconv.FormatUint(n, 10)
				}
			}
		}
		l, err := strconv.ParseUint(lo, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("value %q: %w", v, err)
		}
		h, err := strconv.ParseUint(hi, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("value %q: %w", v, err)
		}
		if l > h {
			l, h = h, l
		}
		if h-l >= maxRange {
			return 0, fmt.Errorf("value %q: the range has more than %d numbers", v, maxRange)
		}
		for n := l; ; n++ {
			if !seen[n] {
				seen[n] = true
				set = append(set, n)
			}
			if n >= h {
				break
			}
		}
	}
	o.ValueMaps = append(o.ValueMaps, set)
	return uint32(len(o.ValueMaps) - 1), nil //nolint:gosec // a small count.
}

// nameTable is the table of names that a socket filter accepts, nil for a
// filter on ports.
func nameTable(op tracingpolicy.Operator) map[uint64]string {
	switch op {
	case tracingpolicy.OpProtocol:
		return protocolNames
	case tracingpolicy.OpFamily:
		return familyNames
	case tracingpolicy.OpState:
		return stateNames
	}
	return nil
}
