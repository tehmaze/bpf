package bpfpolicy

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/tracingpolicy"
)

// tracepointTypes are the names a tracepoint argument can give its type, by
// the number of the kernel side type; the sensor takes every name of
// generictypes, the encoder those of the numeric types.
var tracepointTypes = map[string]int32{
	"int":           typeInt,
	"sint32":        typeS32,
	"int32":         typeS32,
	"uint32":        typeU32,
	"sint64":        typeS64,
	"int64":         typeS64,
	"long":          typeS64,
	"uint64":        typeU64,
	"unsigned long": typeU64,
	"ulong":         typeU64,
	"syscall64":     typeSyscall,
}

// EncodeTracepoint makes the state the sensor builds for a tracepoint hook:
// the selector buffer and the maps it refers to, and the arguments, each
// with the offset of its field in the record that format describes. An
// argument without a type, or of type auto, takes the type of its field from
// its size and sign. The policy supplies the lists that InMap values name.
//
// The index of an argument is the index of a field of the format, the common
// fields included. The filters name the arguments the same way; the sensor
// rewrites them to the position of the argument in the hook, as the evaluator
// does.
func EncodeTracepoint(p *tracingpolicy.Policy, h *tracingpolicy.Hook, f *ctx.Format) (*Hook, error) {
	if h.Kind != tracingpolicy.HookTracepoint {
		return nil, unsupported("hook kind %s", h.Kind)
	}
	if h.Raw {
		return nil, unsupported("raw tracepoints")
	}
	out := &Hook{
		Binaries:    map[uint32]binarySel{},
		BinaryPaths: map[uint32][][binaryPathLen]byte{},
		lists:       p.List,
	}
	// The filters see the arguments by position, and the arguments are the
	// copy of the hook that the selector code reads.
	cp := *h
	cp.Args = slices.Clone(h.Args)
	for pos, a := range h.Args {
		if int(a.Index) >= len(f.Fields) {
			return nil, fmt.Errorf("tracepoint %s/%s has %d fields but field %d was requested in args[%d]", h.Subsystem, h.Event, len(f.Fields), a.Index, pos)
		}
		if a.Resolve != "" || a.Source != "" || a.MaxData || a.SizeArgIndex != 0 || a.ReturnCopy {
			return nil, unsupported("argument options on a tracepoint argument")
		}
		field := f.Fields[a.Index]
		ty, err := tracepointType(a.Type, field)
		if err != nil {
			return nil, err
		}
		out.Args = append(out.Args, HookArg{Type: ty, Index: int32(a.Index), Offset: field.Off}) //nolint:gosec // a field index.
		cp.Args[pos].Index = uint32(pos)                                                         //nolint:gosec // a small position.
	}
	cp.Selectors = make([]*tracingpolicy.Selector, len(h.Selectors))
	for i, s := range h.Selectors {
		c := *s
		c.MatchArgs = slices.Clone(s.MatchArgs)
		for j, m := range c.MatchArgs {
			if len(m.Args) > 0 {
				return nil, unsupported("args positions in matchArgs")
			}
			// The sensor goes through the arguments in turn and rewrites
			// the filters that name their field.
			for pos, a := range h.Args {
				if m.Index == a.Index {
					m.Index = uint32(pos) //nolint:gosec // a small position.
				}
			}
			c.MatchArgs[j] = m
		}
		cp.Selectors[i] = &c
	}
	return out.selectorBuffers(&cp)
}

// tracepointType is the kernel side type of an argument: the one the policy
// names, or the one of the field when it has none.
func tracepointType(name string, f ctx.FormatField) (int32, error) {
	if name != "" && name != "auto" {
		ty, ok := tracepointTypes[name]
		if !ok {
			return 0, unsupported("tracepoint argument type %q", name)
		}
		return ty, nil
	}
	return autoType(f)
}

// autoType is the type the sensor gives a field from its declaration, size
// and sign: the integers of 4 and 8 bytes.
func autoType(f ctx.FormatField) (int32, error) {
	decl := f.Decl
	switch {
	case strings.ContainsAny(decl, "[*") || f.DataLoc || f.RelLoc:
		return 0, unsupported("auto type of field %q: arrays, pointers and data_loc", f.Name)
	case strings.Contains(decl, "size_t"):
		return 0, unsupported("auto type of field %q: size_t", f.Name)
	}
	words := strings.Fields(decl)
	if len(words) < 2 {
		return 0, fmt.Errorf("failed to parse field %q", decl)
	}
	switch base := words[len(words)-2]; base {
	case "char", "short", "int", "long", "u8", "u16", "u32", "u64", "unsigned":
	default:
		return 0, fmt.Errorf("output argument %q unsupported: unknown type: %s", f.Name, base)
	}
	switch {
	case f.Size == 4 && f.Signed:
		return typeS32, nil
	case f.Size == 4:
		return typeU32, nil
	case f.Size == 8 && f.Signed:
		return typeS64, nil
	case f.Size == 8:
		return typeU64, nil
	}
	return 0, errors.New("output argument " + f.Name + " unsupported: unknown type")
}
