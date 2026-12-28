package verifier

import (
	"strings"
	"sync"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/btf"
)

// rawTPTypedef is what the kernel puts before the name of a tracepoint to
// name the typedef of the function that its tp_btf programs attach to.
const rawTPTypedef = "btf_trace_"

// rawTPArg names an argument of a tracepoint, counted from zero.
type rawTPArg struct {
	name string
	arg  int
}

// rawTPNull says what a tp_btf program gets for a pointer argument to a
// struct.
type rawTPNull uint8

const (
	// rawTPNonNull is a pointer that the kernel lets a program load through
	// without a null check.
	rawTPNonNull rawTPNull = iota

	// rawTPCheck is a pointer that the kernel refuses a load through before
	// its null check.
	rawTPCheck

	// rawTPScalar is an argument that the kernel hands out as a number.
	rawTPScalar

	// rawTPUntrusted is a pointer that may be loaded through but is not
	// trusted.
	rawTPUntrusted

	// rawTPUnsure is a pointer for which the runs do not say whether it
	// needs a null check.
	rawTPUnsure
)

var rawTPNames = sync.OnceValue(func() map[string]bool {
	m := map[string]bool{}
	for _, n := range strings.Fields(rawTPMeasured) {
		m[n] = true
	}
	return m
})

// rawTPNullness returns what the release v hands a program for the argument
// arg of the tracepoint name. A release between two measured ones gets their
// answer where they agree.
func rawTPNullness(v bpf.KernelVersion, name string, arg int) rawTPNull {
	// The releases before 6.12 take a load through every argument.
	if !v.IsZero() && !v.AtLeast(rawTPReleases[0]) {
		return rawTPNonNull
	}
	col, listed := rawTPArgs[rawTPArg{name, arg}]
	if !listed {
		if rawTPNames()[name] {
			return rawTPNonNull
		}
		return rawTPUnsure
	}
	lo, hi := len(rawTPReleases)-1, len(rawTPReleases)-1
	if !v.IsZero() {
		for i, r := range rawTPReleases {
			if v.AtLeast(r) {
				lo, hi = i, i
				if r != (bpf.KernelVersion{Major: v.Major, Minor: v.Minor}) && i+1 < len(rawTPReleases) {
					hi = i + 1
				}
			}
		}
	}
	if col[lo] != col[hi] {
		return rawTPUnsure
	}
	switch col[lo] {
	case 't':
		return rawTPNonNull
	case 'n':
		return rawTPCheck
	case 's':
		return rawTPScalar
	case 'u':
		return rawTPUntrusted
	}
	return rawTPUnsure
}

// rawTracepoint fills in the target of a tp_btf program: the arguments of the
// tracepoint name, which the typedef btf_trace_name of the kernel's BTF
// describes after a first argument that the program does not see. The
// program returns what it likes.
func (t *traceTarget) rawTracepoint(spec *btf.Spec, name string) error {
	var proto *btf.Type
	if ts := spec.TypesByName(rawTPTypedef+name, btf.KindTypedef); len(ts) > 0 {
		if ptr := spec.Strip(ts[0].Ref); ptr != nil && ptr.Kind == btf.KindPtr {
			proto = spec.Strip(ptr.Ref)
		}
	}
	if proto == nil || proto.Kind != btf.KindFuncProto || len(proto.Params) == 0 {
		return notImpl("tracepoint %s is not in the kernel's BTF", name)
	}
	t.name, t.rawTP = name, true
	t.nparams = len(proto.Params) - 1
	for i, prm := range proto.Params[1:] {
		pt := spec.Strip(prm.Type)
		if prm.Type == 0 || pt == nil {
			return notImpl("parameter %d of tracepoint %s does not resolve", i, name)
		}
		if (pt.Kind == btf.KindStruct || pt.Kind == btf.KindUnion) && pt.Size > 8 {
			return notImpl("parameter %d of tracepoint %s is a struct of %d bytes", i, name, pt.Size)
		}
		t.args = append(t.args, prm.Type)
		t.param = append(t.param, i)
	}
	if len(t.args) > maxTraceArgs {
		return notImpl("tracepoint %s has %d argument slots", name, len(t.args))
	}
	return nil
}

// rawValue is the load of the argument arg of a tracepoint that holds a
// struct or union of type typ by value.
func (tc tracingContext) rawValue(arg int, typ *btf.Type, size int) (ctxAccess, bool) {
	switch {
	case typ.Kind == btf.KindUnion && !tc.c.since(6, 13):
		return ctxAccess{Err: errf(KindContext, "func '%s' arg%d '%s' has type UNION. Only pointer access is allowed",
			tc.t.name, arg, typ.Name)}, false
	case typ.Kind == btf.KindUnion && !tc.c.since(6, 18), !tc.c.since(6, 1):
		// Linux 6.18 takes a union, and no release between it and 6.12 was
		// run. No tracepoint before 6.1 has a struct by value.
		return ctxAccess{Unsupported: true}, true
	}
	return scalarSlot(size)
}

// rawPointer is the 8-byte load of the pointer argument arg of a tracepoint,
// whose type is typ.
func (tc tracingContext) rawPointer(arg int, typ *btf.Type) (ctxAccess, bool) {
	t := tc.t
	scalar := ctxAccess{Type: Scalar, Size: 8, Kernel: true}
	if typ.Ref == 0 {
		return scalar, true
	}
	if tagged(t.spec, typ.Ref) {
		// A __user or __percpu pointer is not to be loaded through, and
		// no run shows one of these as an argument.
		return ctxAccess{Unsupported: true}, true
	}
	to := t.spec.Strip(typ.Ref)
	if to == nil {
		return ctxAccess{Unsupported: true}, true
	}
	notStruct := func(kind string) (ctxAccess, bool) {
		return ctxAccess{Err: errf(KindContext, "func '%s' arg%d type %s is not a struct", t.name, arg, kind)}, false
	}
	switch to.Kind {
	case btf.KindStruct, btf.KindUnion:
		a := ctxAccess{Type: PtrToBTFID, Size: 8, BTFID: to.ID, Kernel: true}
		switch rawTPNullness(tc.c.features.Kernel(), t.name, arg) {
		case rawTPCheck:
			a.Type = PtrToBTFIDOrNull
		case rawTPUnsure:
			a.Type, a.Weak = PtrToBTFIDOrNull, true
		case rawTPScalar:
			return scalar, true
		case rawTPUntrusted:
			a.Untrusted = true
		}
		return a, true
	case btf.KindInt:
		// Before Linux 6.1 only a string is taken.
		if tc.c.since(6, 1) || isString(t.spec, typ.Ref) {
			return scalar, true
		}
		return notStruct("INT")
	case btf.KindVoid:
		if tc.c.since(6, 18) {
			return scalar, true
		}
		return notStruct("UNKNOWN")
	case btf.KindPtr:
		if tc.c.since(7, 1) {
			return scalar, true
		}
		return notStruct("PTR")
	case btf.KindFuncProto:
		if tc.c.since(7, 1) {
			return scalar, true
		}
		return notStruct("FUNC_PROTO")
	}
	return ctxAccess{Unsupported: true}, true
}

// tagged reports whether the type id has a type tag among its modifiers.
func tagged(spec *btf.Spec, id uint32) bool {
	for n := 0; id != 0 && n < 64; n++ {
		t := spec.Type(id)
		if t == nil {
			return false
		}
		switch t.Kind {
		case btf.KindTypeTag:
			return true
		case btf.KindConst, btf.KindVolatile, btf.KindRestrict, btf.KindTypedef:
			id = t.Ref
		default:
			return false
		}
	}
	return false
}

// isString reports whether the type id is what the releases before Linux 6.1
// take for the target of a string pointer: a byte, const or not, that no
// typedef names.
func isString(spec *btf.Spec, id uint32) bool {
	t := spec.Type(id)
	if t != nil && t.Kind == btf.KindConst {
		t = spec.Type(t.Ref)
	}
	return t != nil && t.Kind == btf.KindInt && t.Size == 1
}
