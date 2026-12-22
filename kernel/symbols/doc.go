// Package symbols records the kernel facts a TracingPolicy lint needs: which
// functions a kprobe can attach to (available_filter_functions), which
// tracepoints exist (available_events) and which functions the Override action
// can target (the error-injection list).
//
// A [Profile] holds those lists, and the kprobe blacklist, for one kernel,
// stored as gzip-compressed JSON in profiles/, one file per kernel, named like
// the matching profile of the kernel package (for example
// mainline-6.12.json.gz). [Load] reads an embedded profile by name;
// [ReadProfile] and [WriteProfile] read and write the format. Five profiles add
// about 1.6 MB to a program that calls Load; a program that only uses
// ReadProfile does not carry them.
//
// # Profile format
//
// A profile file is one gzip stream with an empty header (no name, no
// modification time) around compact JSON and a final newline. The JSON object
// has the keys name, arch, release, functions, tracepoints, error_injection,
// format, blacklist and modules, in that order. Format is [FormatVersion];
// [ReadProfile] rejects any other value with [ErrFormat]. Blacklist holds the
// functions a kprobe is refused, and modules the modules whose functions the
// profile lists. The lists are sorted and free of duplicates, so the same kernel
// always gives the same bytes. [BuildProfile] makes a profile from the raw files
// of a kernel, without a running kernel.
//
// The profiles are recorded by the tetragonkern-record command of
// internal/harness, which boots a pinned kernel and runs tetragonkern-probe in
// it. This package does not boot anything.
package symbols
