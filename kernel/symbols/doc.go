// Package symbols records the kernel facts a TracingPolicy lint needs: which
// functions a kprobe can attach to (available_filter_functions), which
// tracepoints exist (available_events) and which functions the Override action
// can target (the error-injection list).
//
// A [Profile] holds those three lists for one kernel, stored as gzip-compressed
// JSON in profiles/, one file per kernel, named like the matching profile of
// the kernel package (for example mainline-6.12.json.gz). [Load] reads an
// embedded profile by name; [ReadProfile] and [WriteProfile] read and write the
// format.
//
// # Profile format
//
// A profile file is one gzip stream with an empty header (no name, no
// modification time) around compact JSON and a final newline. The JSON object
// has the keys name, arch, release, functions, tracepoints and error_injection,
// in that order. The three lists are sorted and free of duplicates, so the same
// kernel always gives the same bytes.
//
// The profiles are recorded by the tetragonkern-record command of
// internal/harness, which boots a pinned kernel and runs tetragonkern-probe in
// it. This package does not boot anything.
package symbols
