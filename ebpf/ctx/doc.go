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
// [Context] is the run-time side. [XDP], [SKB], [Regs], [Tracepoint],
// [SockAddr] and [CgroupSock] build the context of one run, and
// ebpf.VM.RunContext runs a program on it. The two cgroup contexts, struct
// bpf_sock_addr and struct bpf_sock, have a layout for each attach type, and
// [CgroupVerdict] turns the program's return value into the error of the
// system call.
//
// [Env] describes the rest of the world a run sees: the current task, the
// CPU, the clock, and a modelled kernel and user [Memory] that the
// probe_read helpers read.
//
// [Kernel] fills that kernel [Memory] from BTF. It allocates objects shaped
// like the kernel's structs, sets members by dotted path, and builds a
// task_struct from a [Task]. It also models typed kernel variables, including
// per-CPU ones, for ebpf.WithKsyms and [Env.PerCPUBase]. A tracing program
// reads such objects at offsets that CO-RE takes from the running kernel's
// BTF, so the Kernel needs that same BTF.
package ctx
