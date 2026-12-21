// Package tracingpolicy reads Tetragon TracingPolicy documents and evaluates
// them against events without a kernel.
//
// A policy is a cilium.io/v1alpha1 TracingPolicy or TracingPolicyNamespaced,
// read as written for Tetragon: [Parse] accepts the fields of the supported
// Tetragon releases ([Releases]) and rejects anything else with a coded
// [Diagnostic]. Kprobes and tracepoints are evaluated. Uprobes, LSM hooks,
// USDT probes and the selectors that depend on them are read but reported as
// not supported yet ([CodeUnsupported]).
//
// Events come from Tetragon's JSON export (process_kprobe and
// process_tracepoint, with process_exec supplying the binary and parent of
// each process) or from a YAML fixture file written by hand; [ReadExport] and
// [ReadFixtures] turn both into [Event] values.
//
// An [Evaluator] gives the [Verdict] Tetragon would reach for an event:
// selectors are tried in order and the first one whose filters all match
// decides; its actions run. The verdict records the result of every filter,
// so it can explain why a selector did or did not match. A [Coverage] collects
// verdicts over an event set and lists the selectors, values, binaries, process
// filter values and actions that never fired.
package tracingpolicy
