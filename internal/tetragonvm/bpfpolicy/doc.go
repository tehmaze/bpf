// Package bpfpolicy runs the kprobe programs of Tetragon in the pure-Go eBPF
// VM and compares what they do with the verdicts of a
// [github.com/tehmaze/bpf/tracingpolicy.Evaluator].
//
// The sensor of Tetragon turns a TracingPolicy into map contents: the
// configuration of the hook, a buffer that encodes the selectors, and maps
// that the buffer refers to. [Encode] builds the same state from a
// [github.com/tehmaze/bpf/tracingpolicy.Hook] and [Machine.Load] puts it in
// the maps of a loaded generic kprobe object. [Machine.Run] then enters the
// hooked function: it models the task, the execve map entry of the process
// and the arguments in kernel memory, runs the entry program with the tail
// calls the sensor links, and reports whether an event was posted, which
// action it carries, and the signals and overrides the programs asked for.
//
// Only what a policy needs is modelled so far: kprobes on a function or a
// system call whose arguments are int, string, file or path values; matchArgs
// with the Equal, NotEqual, Prefix, Postfix, GreaterThan, LessThan and Mask
// operators; matchBinaries; matchPIDs, matchNamespaces, matchCapabilities and
// the two changes filters; and the Post, NoPost, Sigkill, Signal and Override
// actions, in enforce and monitor mode. A policy outside that fails to encode
// with [ErrUnsupported]; a program that reads memory the model lacks fails
// the run instead of seeing zeros.
//
// The objects are GPL-licensed and are not part of this repository. The tests
// get them, and the BTF of the 6.12 test kernel, from internal/tetragonobj,
// which fetches the pinned release into the user cache on first use. They run
// only with BPF_TETRAGON_OBJECTS=1 and skip when the kernel BTF is not in the
// cache of the VM runner.
package bpfpolicy
