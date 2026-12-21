// Package bpfpolicy runs the kprobe programs of Tetragon in the pure-Go eBPF
// VM and compares what they do with the verdicts of a
// [github.com/tehmaze/bpf/tetragon.Evaluator].
//
// The sensor of Tetragon turns a TracingPolicy into map contents: the
// configuration of the hook, a buffer that encodes the selectors, and maps
// that the buffer refers to. [Encode] builds the same state from a
// [github.com/tehmaze/bpf/tetragon.Hook] and [Machine.Load] puts it in
// the maps of a loaded generic kprobe object. [Machine.Run] then enters the
// hooked function: it models the task, the execve map entry of the process
// and the arguments in kernel memory, runs the entry program with the tail
// calls the sensor links, and reports whether an event was posted, which
// action it carries, and the signals and overrides the programs asked for.
//
// A policy loads either one program set per hook or, as the sensor does by
// default, one kprobe-multi set for all its kprobes. [NewMultiMachine] and
// [Machine.LoadAt] model the second: the configuration and the selector
// buffer have an entry per hook, which the programs find by the attach
// cookie, while the matchBinaries maps are keyed by selector index only, so
// the last hook that has one for an index decides it for all hooks.
//
// The programs keep the baseline of matchNamespaceChanges and
// matchCapabilityChanges in the execve map entry of the process and move it
// after a call that posts. [Call.Continue] runs a later call of a process on
// the entry the earlier calls left, so that a sequence of calls can be
// compared with an evaluator session.
//
// A hook with return: true has a second program set, loaded from the retkprobe
// object into a machine of its own ([NewReturnMachine], [Machine.Return],
// [Machine.LoadReturnAt]); with kprobe multi it is indexed by the position
// among the hooks that return. The sensor creates three maps once and loads
// them into both objects, and so does [NewReturnMachine]: retprobe_map, in
// which an entry leaves what its return needs, keyed by the thread;
// process_call_heap, the per-CPU scratch space of the programs; and
// socktrack_map. Both machines and all their tail call programs use the same
// map objects, so calls can overlap: [Machine.Enter] runs the entry programs of
// a call and [Machine.Leave] its return programs with the return value in the
// register, in any order ([Machine.Run] is the two in a row). The sensor merges
// the two events into one, and drops an entry whose return filters fail, so a
// call posts when both programs send an event: [Outcome.EntryPosted] and
// [Outcome.ReturnPosted] tell them apart. A buffer argument reads its size
// from another argument or, with returnCopy, from the return value.
//
// The model has two CPUs, and [Call.CPU] says which one a call runs on. Threads
// on different CPUs overlap freely and agree with the evaluator in every order
// of entries and returns that the tests try. A thread that
// enters the function again before it returns replaces its own entry in
// retprobe_map, because the key is the thread; the first return consumes the
// entry and the outer call is dropped.
//
// A sock argument is a struct sock in modelled kernel memory, laid out by the
// BTF of the test kernel: [Sock] holds the family, type, protocol and state,
// the addresses (IPv4 ones in the 32-bit members of the common part, others in
// the IPv6 members), the local port in host order and the remote port in
// network order, as the kernel keeps them. The event holds a fixed record of
// 64 bytes for it: the two addresses, the ports, the protocol and the family,
// the address of the socket, the mark and the priority, the type and the
// state. The filters on it are the address filters (SAddr, DAddr and their
// negations), the port filters with their ranges and privileged-port
// variants, and Protocol, Family and State. The sensor puts the networks of
// an address filter in an IPv4 and an IPv6 LPM map and the numbers of the
// others in a hash map, all of them inner maps whose size the template of the
// map of maps leaves free. Under kprobe multi the hooks number these maps from
// zero each and load them into the shared maps one after the other, so the
// last hook that has a map with an ID decides it for all hooks. The programs
// look an address up by the family of the socket, without unmapping IPv4-mapped
// IPv6 addresses.
//
// A tracepoint hook runs in the generic tracepoint object, which the sensor
// loads once for each tracepoint ([NewTracepointMachine]). Its program gets the
// record of the event as its context, laid out by the format of the
// tracepoint from tracefs, and [Call.Fields] sets the fields of the record by
// name. [EncodeTracepoint] builds the state from the hook and that format. An
// argument names a field by its index in the format, the common fields
// included; the configuration holds the offset of the field and a type, the
// one the policy names or, without one, the one of the size and sign of an
// integer field of 4 or 8 bytes. The sensor rewrites the index of a matchArgs
// filter from the index of the field to the position of the argument, one
// argument at a time, so an index that an earlier rewrite produced is
// rewritten again. A syscall64 argument is the number of a system call in a
// 64-bit word: for a task that makes a call of the 32-bit ABI ([Process.Compat],
// TS_COMPAT in the status word of its thread_info) the programs set bit 31.
// The system calls of a list in an InMap filter are numbers of the x86_64
// table, unless the entry says another ABI, as "i386/sys_dup" does; those of the
// 32-bit ABIs carry bit 31.
//
// Only what a policy needs is modelled so far: kprobes on a function or a
// system call whose arguments are int, uint32, size_t, char_buf, string, file,
// path or sock values, or nop; tracepoints, not raw ones, whose arguments are
// numbers of 4 or 8 bytes or syscall64; an int return value; matchArgs and
// matchReturnArgs with the Equal, NotEqual, Prefix, Postfix, GreaterThan,
// LessThan and Mask operators, InRange, NotInRange, InMap and NotInMap on
// numbers, and the socket operators; matchBinaries, with followChildren for In
// and NotIn; matchPIDs,
// matchNamespaces, matchCapabilities and the two changes filters; and the
// Post, NoPost, Sigkill, Signal and Override actions (also as
// matchReturnActions), in enforce and monitor mode. A policy outside that
// fails to encode with [ErrUnsupported]; a program that reads memory the model
// lacks fails the run instead of seeing zeros.
//
// followChildren is a model. Each section that has it is a set, numbered in
// the order the machine first sees it, and a process entry carries the sets of
// the binaries in Process.Execs and Binary. [Machine.WriteProcessTo] writes
// that entry, with Process.Parent and Process.Backfilled for the check on the
// binary of the parent. How the exec sensor of the agent fills the entry on an
// exec is not recorded yet.
//
// The objects are GPL-licensed and are not part of this repository. The tests
// get them, and the BTF of the 6.12 test kernel, from internal/tetragonobj,
// which fetches the pinned release into the user cache on first use. They run
// only with BPF_TETRAGON_OBJECTS=1 and skip when the kernel BTF is not in the
// cache of the VM runner.
package bpfpolicy
