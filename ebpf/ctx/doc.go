// Package ctx models the contexts that eBPF programs of each type run on.
//
// A program's first argument, r1, points to its context: struct xdp_md for
// XDP, struct __sk_buff for socket filters and tc programs, struct pt_regs
// for kprobes and a tracefs record for tracepoints. The kernel does not let
// a program read these structs as plain memory. Its verifier checks each
// access against a per-type list of fields, sizes and permissions, and then
// rewrites the load: the 32-bit xdp_md.data field becomes a 64-bit pointer
// into the packet. [Layout] holds those rules for one program type, and
// [Lookup] finds it. The verifier in package ebpf/verifier reads the same
// layouts.
//
// [Context] is the run-time side. [XDP], [SKB], [Regs] and [Tracepoint]
// build the context of one run, and ebpf.VM.RunCtx runs a program on it.
//
// [Env] describes the rest of the world a run sees: the current task, the
// CPU, the clock, and a modelled kernel and user [Memory] that the
// probe_read helpers read.
package ctx
