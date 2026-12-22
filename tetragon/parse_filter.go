package tetragon

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Limits copied from Tetragon. Each cites the file of the v1.8.0 tree they
// come from; v1.7.1 has the same numbers unless a comment says otherwise.
const (
	// maxMatchValues is MAX_MATCH_VALUES: the values of one numeric filter
	// (selectors/kernel.go writeMatchValues and writeMatchValuesRange).
	maxMatchValues = 4

	// maxPIDValues is the values of one matchPIDs entry
	// (selectors/kernel.go pidSelectorValue).
	maxPIDValues = 4

	// maxNamespaceValues is the values of one matchNamespaces entry
	// (selectors/kernel.go namespaceSelectorValue).
	maxNamespaceValues = 4

	// maxArgFilters is the matchArgs, matchData and matchCEL entries of one
	// selector on kernels with large programs (selectors/kernel.go
	// ParseMatchArgs). Older kernels allow one; the parser does not know the
	// kernel and uses the larger number.
	maxArgFilters = 5

	// maxNamespaceFilters is the matchNamespaces entries of a selector on
	// kernels with large programs (selectors/kernel.go ParseMatchNamespaces);
	// older kernels allow four.
	maxNamespaceFilters = 10

	// maxSelectors is MAX_SELECTORS (selectors/selectors.go).
	maxSelectors = 5

	// maxActions is the actions of one selector (selectors/kernel.go
	// ParseMatchActions).
	maxActions = 3

	// maxStringEqual is the longest string an Equal or NotEqual filter takes
	// on kernels from 5.11 (selectors/selectors.go ArgStringSelectorValue:
	// MaxStringMapsSize-2). Kernels from 5.4 take 510, older ones 143.
	maxStringEqual = 4094

	// maxStringEqualOld is the same limit on kernels from 5.4 up to 5.11.
	maxStringEqualOld = 510

	// maxPrefixLength is StringPrefixMaxLength (selectors/selectors.go).
	maxPrefixLength = 256

	// maxPostfixLength is StringPostfixMaxLength-1: a postfix needs to be
	// shorter than StringPostfixMaxLength (selectors/kernel.go writePostfix).
	maxPostfixLength = 127

	// maxSubstringLength is the longest SubString value; Tetragon rejects a
	// value of substringMaxLen (100) or more (selectors/kernel.go
	// writeMatchSubString).
	maxSubstringLength = 99

	// maxSubstrings is SubstringMapEntries (selectors/selectors.go).
	maxSubstrings = 100

	// maxBinaryPathBytes is BINARY_PATH_MAX_LEN-1 (api/processapi).
	maxBinaryPathBytes = 255
)

// crdArgOperators is the operator enum of the ArgSelector in the CRD. Other
// spellings that selectors.SelectorOp understands are accepted with a
// warning: Tetragon loads policies through the CRD schema, which rejects
// them.
var crdArgOperators = map[string]bool{
	"Equal": true, "NotEqual": true, "Prefix": true, "NotPrefix": true,
	"Postfix": true, "NotPostfix": true, "GreaterThan": true, "LessThan": true,
	"GT": true, "LT": true, "Mask": true, "SPort": true, "NotSPort": true,
	"SPortPriv": true, "NotSportPriv": true, "DPort": true, "NotDPort": true,
	"DPortPriv": true, "NotDPortPriv": true, "SAddr": true, "NotSAddr": true,
	"DAddr": true, "NotDAddr": true, "Protocol": true, "Family": true,
	"State": true, "InMap": true, "NotInMap": true, "CapabilitiesGained": true,
	"InRange": true, "NotInRange": true, "SubString": true,
	"SubStringIgnCase": true, "CelExpr": true, "FileType": true,
	"NotFileType": true,
}

// opSpellings are the operator spellings selectors.SelectorOp accepts
// (selectors/kernel.go), keyed by the spelling.
var opSpellings = map[string]Operator{
	"gt": OpGreaterThan, "GT": OpGreaterThan, "GreaterThan": OpGreaterThan,
	"lt": OpLessThan, "LT": OpLessThan, "LessThan": OpLessThan,
	"eq": OpEqual, "Equal": OpEqual,
	"neq": OpNotEqual, "NotEqual": OpNotEqual,
	"In": OpIn, "NotIn": OpNotIn,
	"prefix": OpPrefix, "Prefix": OpPrefix,
	"notprefix": OpNotPrefix, "NotPrefix": OpNotPrefix,
	"postfix": OpPostfix, "Postfix": OpPostfix,
	"notpostfix": OpNotPostfix, "NotPostfix": OpNotPostfix,
	"InMap": OpInMap, "NotInMap": OpNotInMap,
	"mask": OpMask, "Mask": OpMask,
	"saddr": OpSAddr, "Saddr": OpSAddr, "SAddr": OpSAddr,
	"daddr": OpDAddr, "Daddr": OpDAddr, "DAddr": OpDAddr,
	"notsaddr": OpNotSAddr, "NotSaddr": OpNotSAddr, "NotSAddr": OpNotSAddr,
	"notdaddr": OpNotDAddr, "NotDaddr": OpNotDAddr, "NotDAddr": OpNotDAddr,
	"sport": OpSPort, "Sport": OpSPort, "SPort": OpSPort,
	"dport": OpDPort, "Dport": OpDPort, "DPort": OpDPort,
	"protocol": OpProtocol, "Protocol": OpProtocol,
	"notsport": OpNotSPort, "NotSport": OpNotSPort, "NotSPort": OpNotSPort,
	"notdport": OpNotDPort, "NotDport": OpNotDPort, "NotDPort": OpNotDPort,
	"sportpriv": OpSPortPriv, "SportPriv": OpSPortPriv, "SPortPriv": OpSPortPriv,
	"dportpriv": OpDPortPriv, "DportPriv": OpDPortPriv, "DPortPriv": OpDPortPriv,
	"notsportpriv": OpNotSPortPriv, "NotSportPriv": OpNotSPortPriv, "NotSPortPriv": OpNotSPortPriv,
	"notdportpriv": OpNotDPortPriv, "NotDportPriv": OpNotDPortPriv, "NotDPortPriv": OpNotDPortPriv,
	"family": OpFamily, "Family": OpFamily,
	"state": OpState, "State": OpState,
	"CapabilitiesGained": OpCapabilitiesGained,
	"InRange":            OpInRange, "NotInRange": OpNotInRange,
	"SubString": OpSubString, "SubStringIgnCase": OpSubStringIgnCase,
	"FileType": OpFileType, "NotFileType": OpNotFileType,
}

// opCelExpr is the CelExpr operator. It is deprecated in v1.8.0 and parsed
// but not evaluated here.
const opCelExpr Operator = "CelExpr"

// lookupOperator resolves a written operator.
func lookupOperator(written string) (Operator, bool) {
	if written == "CelExpr" {
		return opCelExpr, true
	}

	op, ok := opSpellings[written]

	return op, ok
}

// operatorNames lists the CRD spellings of a set of operators, for messages.
func operatorNames(ops ...Operator) string {
	names := make([]string, len(ops))
	for i, o := range ops {
		names[i] = string(o)
	}

	return strings.Join(names, ", ")
}

// operatorField reads the operator of a filter, resolves its spelling and
// checks it is one of allowed. It returns the canonical operator and
// whether the filter can go on.
//
// crd is the set of exact spellings the CRD enum of the field allows;
// spellings outside it that Tetragon's own table accepts only warn.
func (p *parser) operatorField(e entry, path string, allowed []Operator, crd map[string]bool) (Operator, string, bool) {
	written, ok := p.str(e.val, path)
	if !ok {
		return "", "", false
	}

	op, known := lookupOperator(written)
	if !known {
		msg := fmt.Sprintf("unknown operator %q", written)

		if near := closest(written, sortedKeys(crd)); near != "" {
			msg += fmt.Sprintf("; did you mean %q?", near)
		}

		p.errorf(CodeOperator, p.resolve(e.val), path, "%s", msg)

		return "", written, false
	}

	if op != opCelExpr && !slices.Contains(allowed, op) {
		p.errorf(CodeOperator, p.resolve(e.val), path, "operator %s is not valid here; use one of %s", written, operatorNames(allowed...))

		return op, written, false
	}

	if !crd[written] {
		p.warnf(CodeOperator, p.resolve(e.val), path,
			"operator spelling %q is accepted by Tetragon's matcher but not by the CRD schema Tetragon validates policies with; write %q",
			written, canonicalSpelling(op, crd))
	}

	return op, written, true
}

func sortedKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}

	slices.Sort(keys)

	return keys
}

// canonicalSpelling returns the CRD spelling of op.
func canonicalSpelling(op Operator, crd map[string]bool) string {
	for _, s := range sortedKeys(crd) {
		if o, ok := lookupOperator(s); ok && o == op {
			return s
		}
	}

	return string(op)
}

var (
	opsInNotIn = []Operator{OpIn, OpNotIn}

	opsBinary = []Operator{OpIn, OpNotIn, OpPrefix, OpNotPrefix, OpPostfix, OpNotPostfix}

	// opsArg is every operator a matchArgs entry can use (CRD enum).
	opsArg = []Operator{
		OpEqual, OpNotEqual, OpPrefix, OpNotPrefix, OpPostfix, OpNotPostfix,
		OpGreaterThan, OpLessThan, OpMask, OpSPort, OpNotSPort, OpSPortPriv,
		OpNotSPortPriv, OpDPort, OpNotDPort, OpDPortPriv, OpNotDPortPriv,
		OpSAddr, OpNotSAddr, OpDAddr, OpNotDAddr, OpProtocol, OpFamily,
		OpState, OpInMap, OpNotInMap, OpCapabilitiesGained, OpInRange,
		OpNotInRange, OpSubString, OpSubStringIgnCase, OpFileType,
		OpNotFileType,
	}

	crdInNotIn = map[string]bool{"In": true, "NotIn": true}

	crdBinary = map[string]bool{
		"In": true, "NotIn": true, "Prefix": true, "NotPrefix": true,
		"Postfix": true, "NotPostfix": true,
	}
)

// hookCtx is what filters need to know about the hook they belong to.
type hookCtx struct {
	hook *Hook
	path string
	spec *specCtx

	// returnArg is the declared return argument; nil if there is none.
	returnArg *Arg

	// substrings counts the distinct SubString values of the hook.
	substrings map[string]bool

	// hasSet says that a Set action of the hook was read.
	hasSet bool
}

// typeOf returns the flags and name of a declared argument type.
func typeOf(a *Arg) (typeFlags, string) {
	if a.Type == "" {
		return tfAuto, "auto"
	}

	return argTypes[a.Type], a.Type
}

// argFilters reads matchArgs (ret false) or matchReturnArgs (ret true).
func (p *parser) argFilters(n *yaml.Node, path string, h *hookCtx, ret bool) []ArgFilter {
	items, ok := p.sequence(n, path)
	if !ok {
		return nil
	}

	var out []ArgFilter

	for i, it := range items {
		ipath := at(path, i)

		o := p.object(it, ipath, schemaArgFilter)
		if o == nil {
			continue
		}

		if af, ok := p.argFilter(o, ipath, h, ret); ok {
			out = append(out, af)
		}
	}

	return out
}

func (p *parser) argFilter(o *object, path string, h *hookCtx, ret bool) (ArgFilter, bool) {
	var (
		af    ArgFilter
		good  = true
		index int64
		args  []int64
		vals  []string
		vnode []*yaml.Node
	)

	af.Pos = p.pos(o.node)

	for _, e := range o.entries {
		if p.isNull(e.val) {
			continue
		}

		fpath := join(path, e.name)

		switch e.name {
		case "index":
			v, ok := p.integer(e.val, fpath, 0, math.MaxInt32)
			index, good = v, good && ok
		case "args":
			items, ok := p.sequence(e.val, fpath)
			good = good && ok

			for j, it := range items {
				v, ok := p.integer(it, at(fpath, j), 0, math.MaxUint32)
				if ok {
					args = append(args, v)
					af.Args = append(af.Args, uint32(v))
				}

				good = good && ok
			}
		case "values":
			v, nodes, ok := p.strings(e.val, fpath)
			vals, vnode, good = v, nodes, good && ok
		}
	}

	opEntry, ok := o.get("operator")
	if !ok || p.isNull(opEntry.val) {
		p.errorf(CodeRequired, o.node, join(path, "operator"), "operator is required")

		return af, false
	}

	op, written, ok := p.operatorField(opEntry, join(path, "operator"), opsArg, crdArgOperators)
	af.Operator, af.Written = op, written
	af.Values = vals

	if !ok || !good {
		return af, false
	}

	// Resolve the argument the filter reads.
	sig := h.hook.Args
	if ret {
		sig = nil
		if h.returnArg != nil {
			sig = []Arg{*h.returnArg}
		}
	}

	var (
		ty     = tfAuto
		tyName = "auto"
	)

	switch {
	case ret && h.returnArg == nil:
		// The hook warns once that the return filters are never evaluated.
		af.Index = uint32(index)
	case len(args) > 0:
		first := args[0]
		if first >= int64(len(sig)) {
			p.errorf(CodeArgIndex, o.node, join(path, "args"),
				"args[0] is %d, but the hook declares %d arguments (args positions start at 0)", first, len(sig))

			return af, false
		}

		af.Index = sig[first].Index
		ty, tyName = typeOf(&sig[first])
	default:
		af.Index = uint32(index)

		found := false

		for i := range sig {
			if sig[i].Index == uint32(index) {
				found = true
				ty, tyName = typeOf(&sig[i])

				break
			}
		}

		// A tracepoint filter names a field of the tracepoint format; an
		// index that is no field is read as a position in args
		// (generictracepoint.go InitKernelSelectors only rewrites the
		// indexes it finds among the fields).
		if !found && h.hook.Kind == HookTracepoint && !ret && index < int64(len(sig)) {
			found = true
			ty, tyName = typeOf(&sig[index])
		}

		if !found {
			p.errorf(CodeArgIndex, o.node, join(path, "index"),
				"%s %d is not among the hook's argument indexes (%s)", filterRefName(ret), index, indexList(sig))

			return af, false
		}
	}

	return af, p.checkArgFilter(&af, o, path, h, ty, tyName, vals, vnode, args)
}

func filterRefName(ret bool) string {
	if ret {
		return "return argument index"
	}

	return "argument index"
}

// indexList formats the argument indexes of a hook.
func indexList(sig []Arg) string {
	if len(sig) == 0 {
		return "the hook declares no arguments"
	}

	idx := make([]string, len(sig))
	for i := range sig {
		idx[i] = strconv.FormatUint(uint64(sig[i].Index), 10)
	}

	return strings.Join(idx, ", ")
}

// checkArgFilter validates the operator and values of one filter against the
// type of the argument. It returns false when an error was reported.
func (p *parser) checkArgFilter(af *ArgFilter, o *object, path string, h *hookCtx, ty typeFlags, tyName string, vals []string, vnodes []*yaml.Node, args []int64) bool {
	var (
		opPath   = join(path, "operator")
		valPath  = join(path, "values")
		opNode   = o.byName["operator"].val
		unknownT = ty&tfAuto != 0
		good     = true
	)

	valueAt := func(i int) (*yaml.Node, string) {
		if i < len(vnodes) {
			return vnodes[i], at(valPath, i)
		}

		return o.node, valPath
	}

	opErr := func(format string, a ...any) {
		p.errorf(CodeOperator, p.resolve(opNode), opPath, format, a...)

		good = false
	}

	needValues := func() {
		if len(vals) == 0 {
			p.warnf(CodeValue, o.node, valPath, "operator %s without values never matches", af.Written)
		}
	}

	switch op := af.Operator; op {
	case opCelExpr:
		p.unsupported(o.node, path, "the CelExpr operator is not supported yet; use matchArgs filters with the other operators")

		return false

	case OpEqual, OpNotEqual:
		needValues()

		if ty&tfStr != 0 {
			good = p.stringValues(vals, valueAt, maxStringEqual, CodeLimit, "Equal") && good

			return good
		}

		return p.numericValues(op, vals, valueAt, ty, tyName, opErr) && good

	case OpGreaterThan, OpLessThan, OpMask:
		needValues()

		if ty&tfStr != 0 {
			opErr("operator %s does not take %s arguments; it compares numbers", af.Written, tyName)

			return false
		}

		return p.numericValues(op, vals, valueAt, ty, tyName, opErr) && good

	case OpPrefix, OpNotPrefix:
		needValues()

		for i, v := range vals {
			if len(v) > maxPrefixLength {
				nd, vp := valueAt(i)
				p.errorf(CodeLimit, nd, vp, "prefix is %d bytes long; Tetragon accepts at most %d", len(v), maxPrefixLength)

				good = false
			}
		}

		if !unknownT && ty&(tfStr|tfSockUn) == 0 {
			p.warnf(CodeOperator, p.resolve(opNode), opPath, "operator %s compares strings; the %s type is not one", af.Written, tyName)
		}

		return good

	case OpPostfix, OpNotPostfix:
		needValues()

		for i, v := range vals {
			nd, vp := valueAt(i)

			switch {
			case v == "" && p.limits.emptyPostfixFatal:
				p.errorf(CodeValue, nd, vp, "an empty postfix is not allowed")

				good = false
			case len(v) > maxPostfixLength:
				p.errorf(CodeLimit, nd, vp, "postfix is %d bytes long; Tetragon accepts at most %d", len(v), maxPostfixLength)

				good = false
			}
		}

		if !unknownT && ty&(tfStr|tfSockUn) == 0 {
			p.warnf(CodeOperator, p.resolve(opNode), opPath, "operator %s compares strings; the %s type is not one", af.Written, tyName)
		}

		return good

	case OpInRange, OpNotInRange:
		needValues()

		if !unknownT && ty&tfInt == 0 {
			opErr("operator %s needs an integer argument; the type is %s", af.Written, tyName)

			return false
		}

		if len(vals) > maxMatchValues {
			p.errorf(CodeLimit, o.byName["values"].val, valPath, "%s supports up to %d ranges, found %d", af.Written, maxMatchValues, len(vals))

			good = false
		}

		for i, v := range vals {
			nd, vp := valueAt(i)
			good = p.rangeValue(v, nd, vp, ty) && good
		}

		return good

	case OpInMap, OpNotInMap:
		needValues()

		if !unknownT && ty&tfInt == 0 {
			opErr("operator %s needs an integer argument; the type is %s", af.Written, tyName)

			return false
		}

		for i, v := range vals {
			nd, vp := valueAt(i)
			good = p.mapValue(v, nd, vp, h, ty, tyName) && good
		}

		return good

	case OpSPort, OpNotSPort, OpDPort, OpNotDPort, OpProtocol, OpFamily, OpState:
		needValues()

		if !p.socketOperator(op, af.Written, ty, tyName, opErr) {
			return false
		}

		for i, v := range vals {
			nd, vp := valueAt(i)
			good = p.socketValue(op, v, nd, vp) && good
		}

		return good

	case OpSAddr, OpNotSAddr, OpDAddr, OpNotDAddr:
		needValues()

		if !unknownT {
			switch {
			case ty&tfSock == 0:
				opErr("operator %s needs a sock, socket, skb or sockaddr argument; the type is %s", af.Written, tyName)

				return false
			case ty&tfSockaddr != 0 && (op == OpDAddr || op == OpNotDAddr):
				opErr("a sockaddr argument supports only SAddr, NotSAddr, SPort, NotSPort, SPortPriv, NotSPortPriv and Family")

				return false
			}
		}

		for i, v := range vals {
			nd, vp := valueAt(i)
			if err := parseAddress(v); err != nil {
				p.errorf(CodeValue, nd, vp, "%q is not an IP address or CIDR: %v", v, err)

				good = false
			}
		}

		return good

	case OpSPortPriv, OpNotSPortPriv, OpDPortPriv, OpNotDPortPriv:
		if !unknownT {
			switch {
			case ty&tfSock == 0:
				opErr("operator %s needs a sock, socket, skb or sockaddr argument; the type is %s", af.Written, tyName)

				return false
			case ty&tfSockaddr != 0 && (op == OpDPortPriv || op == OpNotDPortPriv):
				opErr("a sockaddr argument supports only SAddr, NotSAddr, SPort, NotSPort, SPortPriv, NotSPortPriv and Family")

				return false
			}
		}

		if len(vals) > 0 {
			p.warnf(CodeValue, o.byName["values"].val, valPath, "operator %s takes no values; they are ignored", af.Written)
		}

		return good

	case OpFileType, OpNotFileType:
		needValues()

		if !unknownT && ty&tfFile == 0 {
			opErr("operator %s needs a file or path argument; the type is %s", af.Written, tyName)

			return false
		}

		for i, v := range vals {
			if !slices.Contains(fileTypes, v) {
				nd, vp := valueAt(i)
				p.errorf(CodeValue, nd, vp, "unknown file type %q; use one of %s", v, strings.Join(fileTypes, ", "))

				good = false
			}
		}

		if len(vals) > maxMatchValues {
			p.errorf(CodeLimit, o.byName["values"].val, valPath, "%s supports up to %d values, found %d", af.Written, maxMatchValues, len(vals))

			good = false
		}

		return good

	case OpCapabilitiesGained:
		return p.capabilitiesGained(af, o, path, h, args, opErr)

	case OpSubString, OpSubStringIgnCase:
		needValues()

		if !unknownT && ty&tfStr == 0 {
			p.warnf(CodeOperator, p.resolve(opNode), opPath,
				"operator %s only reads string, file, path, buffer and similar arguments; Tetragon accepts it on %s but writes no filter", af.Written, tyName)

			return good
		}

		for i, v := range vals {
			nd, vp := valueAt(i)

			if len(v) > maxSubstringLength {
				p.errorf(CodeLimit, nd, vp, "substring is %d bytes long; Tetragon accepts at most %d", len(v), maxSubstringLength)

				good = false

				continue
			}

			if h.substrings == nil {
				h.substrings = map[string]bool{}
			}

			if !h.substrings[v] && len(h.substrings) >= maxSubstrings {
				p.errorf(CodeLimit, nd, vp, "a hook supports at most %d distinct substrings", maxSubstrings)

				good = false

				continue
			}

			h.substrings[v] = true
		}

		return good
	}

	return good
}

// stringValues checks values compared as strings: only their length is
// limited.
func (p *parser) stringValues(vals []string, valueAt func(int) (*yaml.Node, string), limit int, code, what string) bool {
	good := true

	for i, v := range vals {
		nd, vp := valueAt(i)

		switch {
		case len(v) > limit:
			p.errorf(code, nd, vp, "%s value is %d bytes long; Tetragon accepts at most %d", what, len(v), limit)

			good = false
		case len(v) > maxStringEqualOld:
			p.warnf(code, nd, vp, "%s value is %d bytes long; kernels before 5.11 accept at most %d", what, len(v), maxStringEqualOld)
		}
	}

	return good
}

// numericValues checks the values of a numeric operator against the
// argument type, the way writeMatchValues reads them.
func (p *parser) numericValues(op Operator, vals []string, valueAt func(int) (*yaml.Node, string), ty typeFlags, tyName string, opErr func(string, ...any)) bool {
	if ty&tfAuto != 0 {
		return true
	}

	switch {
	case ty&tfSock != 0 || tyName == "net_device":
		opErr("the sock, socket, skb, sockaddr and net_device types do not support operator %s", op)

		return false
	case ty&(tfS32|tfU32|tfS64|tfU64|tfCap) == 0:
		opErr("operator %s does not support the %s type", op, tyName)

		return false
	}

	good := true

	if len(vals) > maxMatchValues {
		nd, vp := valueAt(maxMatchValues)
		p.errorf(CodeLimit, nd, vp, "operator %s supports up to %d values, found %d; consider InMap or NotInMap", op, maxMatchValues, len(vals))

		good = false
	}

	for i, v := range vals {
		nd, vp := valueAt(i)

		var err error

		switch {
		case ty&tfCap != 0:
			err = capabilityMask(v)
		case ty&tfS32 != 0:
			_, err = strconv.ParseInt(v, 0, 32)
		case ty&tfU32 != 0:
			_, err = strconv.ParseUint(v, 0, 32)
		case ty&tfS64 != 0:
			_, err = strconv.ParseInt(v, 0, 64)
		default:
			_, err = strconv.ParseUint(v, 0, 64)
		}

		if err != nil {
			p.errorf(CodeValue, nd, vp, "value %q does not fit the %s type: %s", v, tyName, numberProblem(err))

			good = false
		}
	}

	return good
}

// numberProblem phrases a strconv error.
func numberProblem(err error) string {
	switch {
	case errors.Is(err, strconv.ErrRange):
		return "out of range"
	case errors.Is(err, strconv.ErrSyntax):
		return "not a number (or negative for an unsigned type)"
	}

	return err.Error()
}

// capabilityMask reads what parseCapabilitiesMask reads: an integer, or a
// comma-separated list of capability names.
func capabilityMask(s string) error {
	if _, err := strconv.ParseUint(s, 0, 64); err == nil {
		return nil
	}

	for _, c := range strings.Split(s, ",") {
		name := strings.ToUpper(strings.TrimSpace(c))
		if !slices.Contains(capabilityNames, name) {
			return fmt.Errorf("capability %q unknown", name)
		}
	}

	return nil
}

// rangeValue checks "min:max" of InRange and NotInRange
// (selectors/kernel.go writeMatchValuesRange).
func (p *parser) rangeValue(v string, nd *yaml.Node, vp string, ty typeFlags) bool {
	parts := strings.Split(v, ":")
	if len(parts) != 2 {
		p.errorf(CodeValue, nd, vp, "range %q is invalid: write it as min:max", v)

		return false
	}

	good := true
	small := ty&(tfS32|tfU32) != 0

	for _, part := range parts {
		n, err := strconv.ParseInt(part, 0, 64)
		if err != nil {
			p.errorf(CodeValue, nd, vp, "range %q is invalid: %q is %s", v, part, numberProblem(err))

			good = false

			continue
		}

		if small && n > math.MaxUint32 {
			p.errorf(CodeValue, nd, vp, "range %q is out of range: the limit for this type is %d", v, uint32(math.MaxUint32))

			good = false
		}
	}

	return good
}

// mapValue checks one value of InMap and NotInMap: a number, a "min:max"
// range or a "list:NAME" reference (selectors/kernel.go
// writeMatchValuesInMap and writeRangeInMap).
func (p *parser) mapValue(v string, nd *yaml.Node, vp string, h *hookCtx, ty typeFlags, tyName string) bool {
	if name, ok := strings.CutPrefix(v, "list:"); ok {
		l := h.spec.lists[name]

		switch {
		case l == nil:
			p.errorf(CodeList, nd, vp, "list %q is not defined in spec.lists", name)

			return false
		case l.Type != "syscalls" && l.Type != "generated_syscalls":
			p.errorf(CodeList, nd, vp, "list %q is not a syscall list; InMap reads lists of type syscalls or generated_syscalls", name)

			return false
		case ty&tfAuto == 0 && ty&tfSyscall == 0:
			// Tetragon's list reader fails the load for any other type
			// (sensors/tracing/lists_linux.go Read). The real agent refuses
			// its own example list-syscalls-tracepoint.yaml, which reads a
			// list into a uint64 argument (testdata/oracle).
			p.errorf(CodeList, nd, vp, "list %q needs a syscall64 argument; the type is %s and Tetragon fails to load the list for it", name, tyName)

			return false
		}

		return true
	}

	parts := strings.Split(v, ":")
	if len(parts) > 2 {
		p.errorf(CodeValue, nd, vp, "range %q is invalid: write it as min:max", v)

		return false
	}

	if ty&tfAuto != 0 {
		return true
	}

	good := true

	for _, part := range parts {
		var err error

		if ty&(tfS32|tfS64) != 0 {
			_, err = strconv.ParseInt(part, 10, 64)
		} else {
			_, err = strconv.ParseUint(part, 10, 64)
		}

		if err != nil {
			p.errorf(CodeValue, nd, vp, "value %q is invalid for the %s type: %s", v, tyName, numberProblem(err))

			good = false
		}
	}

	return good
}

// socketOperator checks that a port, protocol, family or state operator fits
// the argument type.
func (p *parser) socketOperator(op Operator, written string, ty typeFlags, tyName string, opErr func(string, ...any)) bool {
	if ty&tfAuto != 0 {
		return true
	}

	if ty&(tfSock|tfSockUn) == 0 {
		opErr("operator %s needs a sock, socket, skb, sockaddr or sockaddr_un argument; the type is %s", written, tyName)

		return false
	}

	if ty&tfSock == 0 && ty&tfSockUn != 0 && op != OpFamily {
		opErr("a sockaddr_un argument supports only Family and the string operators (Equal, NotEqual, Prefix, NotPrefix)")

		return false
	}

	if ty&tfSockaddr != 0 && (op == OpDPort || op == OpNotDPort || op == OpProtocol || op == OpState) {
		opErr("a sockaddr argument supports only SAddr, NotSAddr, SPort, NotSPort, SPortPriv, NotSPortPriv and Family")

		return false
	}

	return true
}

// socketValue checks one value of a port, protocol, family or state
// operator: a number, a "min:max" range, or for Protocol, Family and State
// the Tetragon name of one (selectors/kernel.go writeRangeInMap).
func (p *parser) socketValue(op Operator, v string, nd *yaml.Node, vp string) bool {
	parts := strings.Split(v, ":")
	if len(parts) > 2 {
		p.errorf(CodeValue, nd, vp, "range %q is invalid: write it as min:max", v)

		return false
	}

	if len(parts) == 1 {
		var names []string

		switch op {
		case OpProtocol:
			names = ipProtocols
		case OpFamily:
			names = addressFamilies
		case OpState:
			names = tcpStates
		}

		if slices.Contains(names, v) {
			return true
		}
	}

	good := true

	var bounds []uint64

	for _, part := range parts {
		n, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			p.errorf(CodeValue, nd, vp, "%q is not valid for %s: %s%s", part, op, numberProblem(err), socketNameHint(op))

			good = false

			continue
		}

		bounds = append(bounds, n)

		if (op == OpSPort || op == OpNotSPort || op == OpDPort || op == OpNotDPort) && n > math.MaxUint16 {
			p.warnf(CodeValue, nd, vp, "port %d is above 65535 and never matches", n)
		}
	}

	if len(bounds) == 2 && bounds[0] > bounds[1] {
		p.warnf(CodeValue, nd, vp, "range %q is written backwards; Tetragon swaps the bounds and reads it as %d:%d", v, bounds[1], bounds[0])
	}

	return good
}

func socketNameHint(op Operator) string {
	switch op {
	case OpProtocol:
		return "; names look like IPPROTO_TCP"
	case OpFamily:
		return "; names look like AF_INET"
	case OpState:
		return "; names look like TCP_ESTABLISHED"
	}

	return ""
}

// parseAddress reads an IP address or CIDR the way parseAddr does.
func parseAddress(v string) error {
	if strings.Contains(v, "/") {
		_, err := netip.ParsePrefix(v)

		return err
	}

	_, err := netip.ParseAddr(v)

	return err
}

// capabilitiesGained checks the args of a CapabilitiesGained filter: the
// positions of the new and the old capability set.
func (p *parser) capabilitiesGained(af *ArgFilter, o *object, path string, h *hookCtx, args []int64, opErr func(string, ...any)) bool {
	if len(args) != 2 {
		p.errorf(CodeArgIndex, o.node, join(path, "args"), "CapabilitiesGained needs args with two positions: the new and the old capability set")

		return false
	}

	good := true

	for i, a := range args {
		if a >= int64(len(h.hook.Args)) {
			p.errorf(CodeArgIndex, o.node, join(path, "args"), "args[%d] is %d, but the hook declares %d arguments", i, a, len(h.hook.Args))

			good = false

			continue
		}

		ty, tyName := typeOf(&h.hook.Args[a])
		if ty&(tfCap|tfAuto) == 0 {
			opErr("CapabilitiesGained needs capability arguments (kernel_cap_t, cap_effective, cap_inheritable or cap_permitted); args[%d] is %s", i, tyName)

			good = false
		}
	}

	return good
}
