// Package tetragon reads Tetragon TracingPolicy documents and evaluates
// them against events without a kernel.
//
// A policy is a cilium.io/v1alpha1 TracingPolicy or TracingPolicyNamespaced,
// read as written for Tetragon: [Parse] accepts the fields of the supported
// Tetragon releases ([Releases]) and rejects anything else with a coded
// [Diagnostic]. Kprobes, tracepoints, LSM hooks and uprobes are evaluated.
// USDT probes and the selectors that depend on them are read but reported as
// not supported yet ([CodeUnsupported]).
//
// Events come from Tetragon's JSON export (process_kprobe,
// process_tracepoint, process_lsm and process_uprobe, with process_exec
// supplying the binary and parent of each process) or from a YAML fixture
// file written by hand; [ReadExport] and [ReadFixtures] turn both into
// [Event] values.
//
// An [Evaluator] gives the [Verdict] Tetragon would reach for an event:
// selectors are tried in order and the first one whose filters all match
// decides; its actions run. The verdict records the result of every filter,
// so it can explain why a selector did or did not match. A verdict that depends
// on a part of the policy that is not evaluated is unknown, and says why in
// Verdict.Unknown. A [Coverage] collects
// verdicts over an event set and lists the selectors, values, binaries, process
// filter values and actions that never fired.
//
// The kernel and the flags of the agent can change a verdict, or make Tetragon
// refuse the policy. An evaluator assumes a recent x86_64 kernel and an agent
// with its default flags, see [EvalOptions]. The page docs/tetragon.md of the
// repository lists what differs on other setups, and package lint checks a
// policy against a recorded kernel.
//
// [Diff] compares two policies. It is a bounded counterexample search, not an
// equivalence proof: it generates events from the values the filters of both
// policies name and the values beside them, varies one dimension at a time,
// and reports the events on which the outcomes differ. "No difference found"
// means the policies agree on every generated event. Socket, byte and
// capability arguments and the changes filters are not generated, and
// combinations of several varied dimensions are not explored.
package tetragon
