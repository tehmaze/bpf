package bpfpolicy

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/tehmaze/bpf/seccomp"
	"github.com/tehmaze/bpf/tracingpolicy"
)

// numType is how the programs compare an argument of a numeric type: the
// width of the value they read and whether they take it as signed.
type numType struct {
	bits   int
	signed bool
}

// numTypes are the numeric types of the arguments the encoder knows, by the
// number of their kernel side type. A syscall64 argument is a 64-bit signed
// number whose bit 31 marks a system call of the 32-bit ABI.
var numTypes = map[int32]numType{
	typeInt:     {32, true},
	typeS32:     {32, true},
	typeU32:     {32, false},
	typeS64:     {64, true},
	typeU64:     {64, false},
	typeSyscall: {64, true},
}

// Operators of the selector encoding that a numeric argument takes, besides
// those of operators: a range of values, and a set of them in a map.
const (
	opInMap      = 10
	opNotInMap   = 11
	opInRange    = 31
	opNotInRange = 32
)

var numOperators = map[tracingpolicy.Operator]uint32{
	tracingpolicy.OpEqual:       opEQ,
	tracingpolicy.OpNotEqual:    opNEQ,
	tracingpolicy.OpGreaterThan: opGT,
	tracingpolicy.OpLessThan:    opLT,
	tracingpolicy.OpMask:        opMask,
	tracingpolicy.OpInMap:       opInMap,
	tracingpolicy.OpNotInMap:    opNotInMap,
	tracingpolicy.OpInRange:     opInRange,
	tracingpolicy.OpNotInRange:  opNotInRange,
}

// is32Bit is the bit the sensor sets in the identifier of a system call of the
// 32-bit ABI, in the lists and in the value the programs read.
const is32Bit = 0x80000000

// matchNumber writes a filter on an argument of a numeric type.
func (o *Hook) matchNumber(w *buf, pos int, ty int32, nt numType, f tracingpolicy.ArgFilter) error {
	op, ok := numOperators[f.Operator]
	if !ok {
		return unsupported("operator %s on a number", f.Operator)
	}
	w.u32(uint32(pos)) //nolint:gosec // a small position.
	w.u32(op)
	length := w.skip()
	w.u32(uint32(ty)) //nolint:gosec // a kernel type number.
	var err error
	switch f.Operator {
	case tracingpolicy.OpInMap, tracingpolicy.OpNotInMap:
		var id uint32
		if id, err = o.valueMap(ty, nt, f.Values); err == nil {
			w.u32(id)
		}
	case tracingpolicy.OpInRange, tracingpolicy.OpNotInRange:
		err = numRanges(w, nt, f.Values)
	default:
		err = numValues(w, nt, f.Values)
	}
	if err != nil {
		return err
	}
	w.close(length)
	return nil
}

// numValues writes the values of an Equal, NotEqual, GreaterThan, LessThan or
// Mask filter, each as wide as the type.
func numValues(w *buf, nt numType, values []string) error {
	if len(values) > maxMatchValues {
		return fmt.Errorf("%d values, at most %d", len(values), maxMatchValues)
	}
	for _, v := range values {
		n, err := parseNum(v, nt, 0)
		if err != nil {
			return err
		}
		if nt.bits == 32 {
			w.u32(uint32(n)) //nolint:gosec // the bits of the 32-bit number.
		} else {
			w.u64(n)
		}
	}
	return nil
}

// parseNum reads a number of the type, as the bits the programs compare. Base
// 0 takes a prefix, as the filters do.
func parseNum(v string, nt numType, base int) (uint64, error) {
	if nt.signed {
		n, err := strconv.ParseInt(v, base, nt.bits)
		if err != nil {
			return 0, fmt.Errorf("value %q: %w", v, err)
		}
		return uint64(n), nil //nolint:gosec // the bits of the number.
	}
	n, err := strconv.ParseUint(v, base, nt.bits)
	if err != nil {
		return 0, fmt.Errorf("value %q: %w", v, err)
	}
	return n, nil
}

// numRanges writes the "min:max" values of an InRange or NotInRange filter,
// as two numbers each. Whatever the type, the ends are read as signed 64-bit
// numbers, and the ends of a 32-bit type must fit 32 bits.
func numRanges(w *buf, nt numType, values []string) error {
	if len(values) > maxMatchValues {
		return fmt.Errorf("%d values, at most %d", len(values), maxMatchValues)
	}
	for _, v := range values {
		lo, hi, ok := strings.Cut(v, ":")
		if !ok {
			return fmt.Errorf("value %q: a range is written min:max", v)
		}
		var ends [2]int64
		for i, s := range []string{lo, hi} {
			n, err := strconv.ParseInt(s, 0, 64)
			if err != nil {
				return fmt.Errorf("value %q: %w", v, err)
			}
			ends[i] = n
		}
		for _, n := range ends {
			if nt.bits == 32 {
				if n > 1<<32-1 {
					return fmt.Errorf("value %q: out of range for 32 bits", v)
				}
				w.u32(uint32(n)) //nolint:gosec // the bits of the number.
			} else {
				w.u64(uint64(n)) //nolint:gosec // the bits of the number.
			}
		}
	}
	return nil
}

// valueMap makes the map of the numbers of an InMap or NotInMap filter and
// returns its ID. A value is a number, a range "low:high", or the name of a
// list of system calls, "list:NAME", for a syscall64 argument.
func (o *Hook) valueMap(ty int32, nt numType, values []string) (uint32, error) {
	// The sensor reads every value of the map as a 64-bit number.
	wide := numType{64, nt.signed}
	var set []uint64
	seen := map[uint64]bool{}
	add := func(n uint64) {
		if !seen[n] {
			seen[n] = true
			set = append(set, n)
		}
	}
	for _, v := range values {
		if name, ok := strings.CutPrefix(v, "list:"); ok {
			ids, err := o.syscallList(name, ty)
			if err != nil {
				return 0, err
			}
			for _, id := range ids {
				add(uint64(id))
			}
			continue
		}
		if lo, hi, ok := strings.Cut(v, ":"); ok {
			l, err := parseNum(lo, wide, 10)
			if err != nil {
				return 0, err
			}
			h, err := parseNum(hi, wide, 10)
			if err != nil {
				return 0, err
			}
			if numLess(wide, h, l) {
				l, h = h, l
			}
			if h-l >= maxRange {
				return 0, fmt.Errorf("value %q: the range has more than %d numbers", v, maxRange)
			}
			for n := l; ; n++ {
				add(n)
				if n == h {
					break
				}
			}
			continue
		}
		n, err := parseNum(v, wide, 10)
		if err != nil {
			return 0, err
		}
		add(n)
	}
	o.ValueMaps = append(o.ValueMaps, set)
	return uint32(len(o.ValueMaps) - 1), nil //nolint:gosec // a small count.
}

// numLess compares two numbers of the type.
func numLess(nt numType, a, b uint64) bool {
	if nt.signed {
		return int64(a) < int64(b) //nolint:gosec // as the programs compare.
	}
	return a < b
}

// syscallList returns the identifiers of the system calls of the list called
// name, which only a syscall64 argument can match.
func (o *Hook) syscallList(name string, ty int32) ([]uint32, error) {
	if o.lists == nil {
		return nil, errors.New("list values need the lists of the policy")
	}
	l := o.lists(name)
	switch {
	case l == nil:
		return nil, fmt.Errorf("list %q is not defined", name)
	case l.Type != "syscalls":
		return nil, fmt.Errorf("list %q has type %q, not syscalls", name, l.Type)
	case ty != typeSyscall:
		return nil, fmt.Errorf("list %q: the argument type is not syscall64", name)
	}
	ids := make([]uint32, 0, len(l.Values))
	for _, v := range l.Values {
		id, err := syscallID(v)
		if err != nil {
			return nil, fmt.Errorf("list %q: %w", name, err)
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// syscallABIs are the ABIs of the system call tables the sensor knows by the
// name the lists give them.
var syscallABIs = map[string]seccomp.Arch{
	"x64":   seccomp.ArchX86_64,
	"i386":  seccomp.ArchI386,
	"arm64": seccomp.ArchAARCH64,
	"arm32": seccomp.ArchARM,
}

// defaultABI is the ABI of a list entry without one: that of the machine the
// sensor runs on, here x86_64.
const defaultABI = "x64"

// syscallID is the identifier a list entry stands for. An entry is a name,
// "sys_dup" or "dup", with an architecture prefix ("__x64_", "__ia32_",
// "__arm64_") or an ABI ("i386/sys_dup") that picks the table it is looked up
// in; without either, the entry is a system call of the default ABI. The
// identifier of a system call of the 32-bit ABIs has bit 31 set.
func syscallID(entry string) (uint32, error) {
	abi, name := defaultABI, entry
	prefixABI := map[string]string{"__x64_": "x64", "__ia32_": "i386", "__arm64_": "arm64"}
	switch parts := strings.Split(entry, "/"); len(parts) {
	case 1:
	case 2:
		abi, name = parts[0], parts[1]
		if _, ok := syscallABIs[abi]; !ok {
			return 0, fmt.Errorf("invalid ABI in %q", entry)
		}
	default:
		return 0, fmt.Errorf("invalid syscall value %q", entry)
	}
	for prefix, a := range prefixABI {
		if rest, ok := strings.CutPrefix(name, prefix); ok {
			name = rest
			if len(strings.Split(entry, "/")) == 1 {
				abi = a
			}
			break
		}
	}
	nr, ok := seccomp.DefaultSyscalls().Number(syscallABIs[abi], strings.TrimPrefix(name, "sys_"))
	if !ok {
		return 0, fmt.Errorf("syscall %q has no number in the %s ABI", entry, abi)
	}
	id := uint32(nr) //nolint:gosec // a system call number.
	if abi == "i386" || abi == "arm32" {
		id |= is32Bit
	}
	return id, nil
}
