package verifier

import (
	"fmt"

	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// supportedTypes are the program types whose rules the package implements:
// the context layout, the helpers on offer and the return value. Verify
// judges only these. A context layout from package ctx is not enough to add
// a type here, since each type also has rules of its own (the return range,
// the helpers it may call, how global functions see their arguments), and a
// program of a type without them could be accepted where the kernel
// rejects it.
var supportedTypes = map[progs.Type]bool{
	progs.TypeSocketFilter: true,
	progs.TypeSchedCLS:     true,
	progs.TypeSchedACT:     true,
	progs.TypeXDP:          true,
	progs.TypeCgroupSKB:    true,

	// The lightweight tunnel types read __sk_buff through the layouts of
	// package ctx; only lwt_xmit may write packet data. Their return value
	// is not checked.
	progs.TypeLWTIn:   true,
	progs.TypeLWTOut:  true,
	progs.TypeLWTXmit: true,

	// The cgroup types, whose return ranges retval.go has and whose
	// contexts package ctx describes. A sockopt program reads and writes
	// the option's value as packet data.
	progs.TypeCgroupSock:     true,
	progs.TypeCgroupSockAddr: true,
	progs.TypeCgroupDevice:   true,
	progs.TypeCgroupSysctl:   true,
	progs.TypeCgroupSockopt:  true,

	// The tracing types. They have no return range and read their context
	// through the layouts of package ctx.
	progs.TypeKprobe:        true,
	progs.TypeTracepoint:    true,
	progs.TypeRawTracepoint: true,
	progs.TypePerfEvent:     true,

	// raw_tracepoint_writable finds a pointer to the tracepoint's buffer in
	// args[0].
	progs.TypeRawTracepointWritable: true,

	// The flow dissector reads the packet and fills the flow keys.
	progs.TypeFlowDissector: true,

	// fentry, fexit and lsm programs read the arguments of the function
	// they attach to, which [Program.AttachTo] names and the BTF of
	// [WithKernelBTF] describes. Without that BTF they are not judged.
	progs.TypeTracing: true,
	progs.TypeLSM:     true,

	// The socket program types. They read their contexts through the
	// layouts of package ctx and call only the helpers that socktypes.go
	// lists; anything else in them is not judged.
	progs.TypeSKSKB:       true,
	progs.TypeSKMsg:       true,
	progs.TypeSKReuseport: true,
	progs.TypeSKLookup:    true,
	progs.TypeSockOps:     true,

	// A syscall program reads a buffer of the caller's as its context;
	// syscall.go has what the oracle settled about it.
	progs.TypeSyscall: true,
}

// Supported reports whether Verify judges programs of type t. For other
// types it returns an error wrapping [ErrNotImplemented].
func Supported(t progs.Type) bool { return supportedTypes[t] }

// checkSupported reports a program type that Verify cannot judge yet. It
// rejects nothing.
func checkSupported(p *Program, c *config) error {
	if !supportedTypes[p.Type] {
		return fmt.Errorf("%w: rules of %v programs", ErrNotImplemented, p.Type)
	}
	if p.Type == progs.TypeCgroupSockAddr && p.AttachType == 0 {
		// Every hook of the type has an attach type of its own, which
		// decides what the program may return. Zero is none of them: the
		// caller, such as a [Checker], did not know it.
		return fmt.Errorf("%w: %v programs without an attach type", ErrNotImplemented, p.Type)
	}
	if p.Type == progs.TypeSyscall {
		if !c.since(5, 14) {
			// The type came with Linux 5.14. The oracle's kernels before
			// 5.15 refused every syscall program as an unknown type, which
			// says nothing about the verifier's rules.
			return fmt.Errorf("%w: syscall programs before Linux 5.14", ErrNotImplemented)
		}
		// Arena maps come with address space casts and arena kfuncs that
		// the walk has no rules for, and the programs of the oracle that
		// use them are syscall programs.
		for i := range p.Maps {
			if p.Maps[i].Type == maps.TypeArena {
				return fmt.Errorf("%w: arena maps", ErrNotImplemented)
			}
		}
	}
	return nil
}

// withAnyProgramType lets Verify walk programs of every type, for the tests
// of rules that belong to types that are not supported as a whole yet.
func withAnyProgramType() Option {
	return func(c *config) { c.anyType = true }
}
