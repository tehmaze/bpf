package tracingpolicy

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/tehmaze/bpf/seccomp"
)

// parseMode says how a value of a numeric type is parsed.
type parseMode uint8

const (
	parseInt32 parseMode = iota
	parseUint32
	parseInt64
	parseUint64
	parseCaps
)

// numKind describes how a numeric argument type is compared.
type numKind struct {
	// bits is the width of the comparison, 32 or 64.
	bits int

	// signed reports a signed comparison; Tetragon does that for int, s32
	// and s64 only.
	signed bool

	// parse is how policy values are parsed.
	parse parseMode

	// syscall marks syscall64.
	syscall bool
}

// numKinds maps the type names of numeric arguments, with the aliases
// Tetragon accepts, to how they compare.
var numKinds = map[string]numKind{
	"int":           {32, true, parseInt32, false},
	"s32":           {32, true, parseInt32, false},
	"sint32":        {32, true, parseInt32, false},
	"int32":         {32, true, parseInt32, false},
	"s16":           {32, false, parseInt32, false},
	"sint16":        {32, false, parseInt32, false},
	"int16":         {32, false, parseInt32, false},
	"s8":            {32, false, parseInt32, false},
	"sint8":         {32, false, parseInt32, false},
	"int8":          {32, false, parseInt32, false},
	"size_t":        {32, false, parseInt32, false},
	"u32":           {32, false, parseUint32, false},
	"uint32":        {32, false, parseUint32, false},
	"u16":           {32, false, parseUint32, false},
	"uint16":        {32, false, parseUint32, false},
	"u8":            {32, false, parseUint32, false},
	"uint8":         {32, false, parseUint32, false},
	"s64":           {64, true, parseInt64, false},
	"sint64":        {64, true, parseInt64, false},
	"int64":         {64, true, parseInt64, false},
	"long":          {64, true, parseInt64, false},
	"u64":           {64, false, parseUint64, false},
	"uint64":        {64, false, parseUint64, false},
	"ulong":         {64, false, parseUint64, false},
	"unsigned long": {64, false, parseUint64, false},

	"syscall64": {64, false, parseInt64, true},

	"cap_inheritable": {64, false, parseCaps, false},
	"cap_permitted":   {64, false, parseCaps, false},
	"cap_effective":   {64, false, parseCaps, false},
	"kernel_cap_t":    {64, false, parseCaps, false},
}

// numRange is an inclusive range of raw values.
type numRange struct{ lo, hi uint64 }

// sysEntry is a system call named by a list: abi is "" for a name without
// ABI, which Tetragon resolves to the default ABI of the host (x64 or arm64),
// never to the 32-bit ones.
type sysEntry struct{ abi, name string }

// numPlan is a compiled numeric filter.
type numPlan struct {
	op     Operator
	kind   numKind
	vals   []uint64
	ranges []numRange
	sys    []sysEntry
}

// raw reduces x to the width of the comparison.
func (k numKind) raw(x uint64) uint64 {
	if k.bits == 32 {
		return x & math.MaxUint32
	}

	return x
}

func (k numKind) parseValue(s string, base int) (uint64, error) {
	switch k.parse {
	case parseInt32:
		n, err := strconv.ParseInt(s, base, 32)

		return uint64(uint32(n)), err
	case parseUint32:
		n, err := strconv.ParseUint(s, base, 32)

		return n, err
	case parseInt64:
		n, err := strconv.ParseInt(s, base, 64)

		return uint64(n), err
	case parseUint64:
		return strconv.ParseUint(s, base, 64)
	default:
		if n, err := strconv.ParseUint(s, base, 64); err == nil {
			return n, nil
		}

		mask, unknown := capMask(strings.Split(s, ","))
		if len(unknown) > 0 {
			return 0, fmt.Errorf("unknown capability %q", unknown[0])
		}

		return mask, nil
	}
}

// less compares raw values the way the kind does.
func (k numKind) less(a, b uint64) bool {
	if !k.signed {
		return a < b
	}

	if k.bits == 32 {
		return int32(uint32(a)) < int32(uint32(b))
	}

	return int64(a) < int64(b)
}

func (k numKind) inRange(x uint64, r numRange) bool {
	return !k.less(x, r.lo) && !k.less(r.hi, x)
}

// compileNum compiles op and values for a numeric argument type. values
// have lists expanded already.
func compileNum(k numKind, op Operator, values []string, p *Policy) (*numPlan, error) {
	np := &numPlan{op: op, kind: k}

	switch op {
	case OpEqual, OpNotEqual, OpGreaterThan, OpLessThan, OpMask:
		for _, s := range values {
			x, err := k.parseValue(s, 0)
			if err != nil {
				return nil, fmt.Errorf("value %q: %w", s, err)
			}

			np.vals = append(np.vals, x)
		}
	case OpInRange, OpNotInRange:
		for _, s := range values {
			lo, hi, ok := strings.Cut(s, ":")
			if !ok {
				return nil, fmt.Errorf("value %q: a range is written min:max", s)
			}

			l, err := k.parseValue(lo, 0)
			if err != nil {
				return nil, fmt.Errorf("value %q: %w", s, err)
			}

			h, err := k.parseValue(hi, 0)
			if err != nil {
				return nil, fmt.Errorf("value %q: %w", s, err)
			}

			np.ranges = append(np.ranges, numRange{l, h})
		}
	case OpInMap, OpNotInMap:
		for _, s := range values {
			if k.syscall {
				if e, ok := parseSyscallName(s); ok {
					np.sys = append(np.sys, e)

					continue
				}
			}

			lo, hi, isRange := strings.Cut(s, ":")
			if !isRange {
				hi = lo
			}

			l, err := k.parseValue(lo, 10)
			if err != nil {
				return nil, fmt.Errorf("value %q: %w", s, err)
			}

			h, err := k.parseValue(hi, 10)
			if err != nil {
				return nil, fmt.Errorf("value %q: %w", s, err)
			}

			np.ranges = append(np.ranges, numRange{l, h})
		}
	default:
		return nil, fmt.Errorf("operator %s does not apply to a numeric argument", op)
	}

	return np, nil
}

// obsNum is the observed numeric value.
type obsNum struct {
	raw uint64
	abi string
}

// match reports whether x passes the filter, and which value did.
func (np *numPlan) match(o obsNum) (bool, int) {
	k := np.kind
	x := k.raw(o.raw)

	switch np.op {
	case OpEqual:
		for i, v := range np.vals {
			if x == v {
				return true, i
			}
		}

		return false, -1
	case OpNotEqual:
		for _, v := range np.vals {
			if x == v {
				return false, -1
			}
		}

		return true, -1
	case OpGreaterThan:
		for i, v := range np.vals {
			if k.less(v, x) {
				return true, i
			}
		}

		return false, -1
	case OpLessThan:
		for i, v := range np.vals {
			if k.less(x, v) {
				return true, i
			}
		}

		return false, -1
	case OpMask:
		for i, v := range np.vals {
			if x&v != 0 {
				return true, i
			}
		}

		return false, -1
	case OpInRange, OpInMap:
		i := np.find(x, o)

		return i >= 0, i
	default: // NotInRange, NotInMap
		return np.find(x, o) < 0, -1
	}
}

// find returns the index of the range or system call that holds x.
func (np *numPlan) find(x uint64, o obsNum) int {
	for i, r := range np.ranges {
		if np.kind.inRange(x, r) {
			return i
		}
	}

	if len(np.sys) == 0 {
		return -1
	}

	name, ok := syscallNameOf(o.raw, o.abi)
	if !ok {
		return -1
	}

	for i, e := range np.sys {
		if e.name == name && e.matchesABI(o.abi) {
			return len(np.ranges) + i
		}
	}

	return -1
}

// matchesABI reports whether a call of ABI abi is the one the entry names. An
// entry without ABI names the default ABI of the host, so it matches the
// 64-bit ABIs and not i386 or arm32 (SyscallVal.ID in Tetragon takes the
// identifier from the default table and sets bit 31 only for an explicit
// 32-bit ABI).
func (e sysEntry) matchesABI(abi string) bool {
	if e.abi == "" {
		return abi == "x64" || abi == "arm64"
	}

	return e.abi == abi
}

// syscallArches maps the ABI names of Tetragon's syscall_id to tables.
var syscallArches = map[string]seccomp.Arch{
	"x64":   seccomp.ArchX86_64,
	"i386":  seccomp.ArchI386,
	"arm64": seccomp.ArchAARCH64,
	"arm32": seccomp.ArchARM,
}

// parseSyscallName reads a syscall list entry such as "sys_dup",
// "__ia32_sys_dup" or "i386/sys_dup". Digits and ranges are not names.
func parseSyscallName(s string) (sysEntry, bool) {
	var e sysEntry

	if strings.Trim(s, "0123456789:") == "" {
		return e, false
	}

	if abi, rest, ok := strings.Cut(s, "/"); ok {
		if _, known := syscallArches[abi]; !known {
			return e, false
		}

		e.abi, s = abi, rest
	}

	for prefix, abi := range map[string]string{"__x64_": "x64", "__ia32_": "i386", "__arm64_": "arm64"} {
		if rest, ok := strings.CutPrefix(s, prefix); ok {
			e.abi, s = abi, rest

			break
		}
	}

	e.name = strings.TrimPrefix(s, "sys_")

	return e, e.name != ""
}

// abiBit is the bit Tetragon sets in a syscall id for the 32-bit ABIs.
const abiBit = 0x80000000

func syscallNameOf(raw uint64, abi string) (string, bool) {
	arch, ok := syscallArches[abi]
	if !ok {
		return "", false
	}

	return seccomp.DefaultSyscalls().Name(arch, int32(raw&^abiBit))
}

// numObserved extracts the numeric value of v.
func numObserved(k numKind, t string, v *Value) (obsNum, string, bool) {
	switch v.Kind {
	case ValueInt:
		return obsNum{raw: uint64(v.Int), abi: "x64"}, fmtNum(k, uint64(v.Int)), true
	case ValueUint:
		o := obsNum{raw: v.Uint, abi: "x64"}

		// The export names the ABI of a syscall_id (Value.Str), such as
		// "arm64"; without it bit 31 marks a 32-bit ABI.
		if _, known := syscallArches[v.Str]; k.syscall && known {
			o.abi = v.Str
		} else if k.syscall && v.Uint&abiBit != 0 {
			o.abi = "i386"
		}

		// The programs compare the identifier with bit 31 set for the
		// 32-bit ABIs, which the export of the id leaves out.
		if k.syscall && (o.abi == "i386" || o.abi == "arm32") {
			o.raw |= abiBit
		}

		return o, fmtNum(k, v.Uint), true
	case ValueCaps:
		if v.Caps == nil {
			return obsNum{}, "", false
		}

		set := v.Caps.Effective

		switch t {
		case "cap_permitted":
			set = v.Caps.Permitted
		case "cap_inheritable":
			set = v.Caps.Inheritable
		}

		m, _ := capMask(set)

		return obsNum{raw: m}, fmt.Sprintf("%v", set), true
	default:
		if k.syscall && len(v.Raw) > 0 {
			var sc struct {
				ID  json.Number `json:"id"`
				ABI string      `json:"abi"`
			}

			if json.Unmarshal(v.Raw, &sc) == nil {
				id, err := strconv.ParseUint(string(sc.ID), 10, 64)
				if err == nil {
					raw := id
					if sc.ABI == "i386" || sc.ABI == "arm32" {
						raw |= abiBit
					}

					return obsNum{raw: raw, abi: sc.ABI}, fmt.Sprintf("syscall %d (%s)", id, sc.ABI), true
				}
			}
		}

		return obsNum{}, "", false
	}
}

func fmtNum(k numKind, raw uint64) string {
	x := k.raw(raw)

	switch {
	case k.signed && k.bits == 32:
		return strconv.FormatInt(int64(int32(uint32(x))), 10)
	case k.signed:
		return strconv.FormatInt(int64(x), 10)
	default:
		return strconv.FormatUint(x, 10)
	}
}
