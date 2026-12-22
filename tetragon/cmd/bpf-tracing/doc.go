// Command bpf-tracing checks Tetragon TracingPolicy files offline.
//
// It parses a policy the way Tetragon does, evaluates recorded or
// hand-written events against it, and reports what the policy decides and
// which of its parts the events exercise. Nothing is loaded into a kernel.
// The policies are read by package tetragon.
//
// Usage:
//
//	bpf-tracing validate [flags] POLICY...
//	bpf-tracing test     [flags] -policy FILE EVENTS...
//	bpf-tracing explain  [flags] -policy FILE EVENTS...
//	bpf-tracing coverage [flags] -policy FILE EVENTS...
//	bpf-tracing lint     [flags] POLICY...
//	bpf-tracing diff     [flags] POLICY_A POLICY_B
//	bpf-tracing version
//
// -release v1.8.0, v1.7.1 or v1.7.0 picks the Tetragon release whose schema and
// limits apply; the default is the newest. -allow-unsupported turns the
// errors for what is not evaluated (USDT, some filters) into
// warnings and drops those parts.
//
// validate prints the diagnostics of each policy file as
// FILE:LINE:COL: error TPxxxx: PATH: message, and exits 1 if any file has
// an error. A warning for a part of the policy that is not evaluated is always
// printed; -W adds the other warnings.
//
// EVENTS are files of events. A JSON or JSON-lines file (.json, .jsonl, or "-"
// for standard input) is Tetragon's export, as written by --export-filename
// or tetra getevents; a YAML file (.yaml, .yml) holds hand-written fixtures,
// described in tetragon/testdata/fixtures/README.md. -format export or
// -format fixtures overrides the extension. -policy names the policy and may
// be repeated. -no-kprobe-multi says the agent attached kprobes one by one
// (--disable-kprobe-multi, or a kernel before 5.18); by default the kprobes
// of a policy share one kprobe-multi program, where Tetragon keeps a single
// matchBinaries per selector index for all of them. -no-uprobe-multi says the
// same of uprobes and USDT probes (--disable-uprobe-multi, a kernel before 6.6,
// or any on arm64).
//
// test compares each event that carries an expectation with the verdict of
// the policy. A fixture states its expectation in expect: the deciding
// selector, the actions, whether the event is posted, whether the process is
// killed, the errno of an override and the policy name. An exported event
// expects what Tetragon did: the reported action and that the event was
// posted. The killed and errno outcomes are compared when the fixture
// states them. An event passes when the verdict of any hook of the policy
// agrees, because Tetragon attaches every hook on its own. Exported events
// are checked against the policy named in the event, and skipped when that
// policy is not given; -all-policies checks them against every policy. A
// fixture that names a policy in expect is treated the same way. An event
// without an expectation is skipped.
//
// Each failing event is printed as one line, FAIL FILE:LINE: NAME (HOOK):
// followed by what differs, and a summary line closes the output:
//
//	N events, M passed, K failed, S skipped
//
// An event whose verdict depends on a part of the policy that is not evaluated
// is printed as UNKNOWN, with the reason, and counted on its own. It is not a
// pass.
//
// -v prints the passing and skipped events too, and -explain prints the
// explanation of each failure.
//
// explain prints the explanation of the verdict for each event: the hook,
// each selector with the result of each filter, the deciding selector and
// the actions that run. When several hooks of the policy match an event, the
// verdict of each is shown. -event N picks the Nth event, counted from 1
// over all files, and -name NAME the events with that name.
//
// coverage prints which hooks, selectors, filter values, binaries and
// actions of the policy fired over the events, as text or, with -json, as a
// JSON document per policy. -min RATIO makes the command exit 1 when the
// share of fired items is under RATIO, a number from 0 to 1; -min-kind
// selector=1,action=0.5 does so per kind of item (hook, selector, value,
// filter, binary or action).
//
// lint checks a policy against a recorded kernel, named by -profile (which
// also picks the feature set) or read from a file with -kernel-profile;
// -features overrides the feature set. It reports hooks whose kprobe symbol,
// LSM hook or tracepoint the kernel does not have, uprobes and USDT probes the
// kernel cannot run, LSM hooks on a kernel whose BPF LSM is not active, tracepoint arguments
// whose index is another field on that kernel, Override actions the kernel cannot
// carry out on their function, and actions the kernel has no helper, program type
// or attach type for.
// -no-kprobe-multi says the agent attaches kprobes one by one. -binary PATH=FILE
// gives the binary that a USDT probe of the policy names as PATH, and can be
// repeated; lint then checks that the binary has the probe and the arguments the
// policy uses, and without it prints that it cannot tell. What the kernel's
// data does not settle is printed as a warning, and so is a kprobe that no
// 64-bit program on arm64 reaches; -W adds the other warnings. The
// exit status is 1 when a policy cannot work on the kernel, and not for a
// warning.
//
// diff looks for an event on which two policy files act differently. It is a
// bounded search, not a proof of equivalence: for each hook either policy
// attaches, it builds events from the values the filters of both policies
// name (arguments, binaries, PIDs, namespaces, capabilities) and the values
// just beside them, varying one thing at a time, and compares what each policy
// does (posted, actions, kill, signal, override). Each file holds one policy.
// When it finds none, the output says the policies agree on every generated
// event; it does not say they are equivalent, and filters on socket, byte and
// capability arguments and the changes filters are skipped (-v lists them).
// Each difference prints the hook, the dimensions that differ, the event and
// the outcome of A and B. -max N caps the events per hook (default 200).
// An event on which the verdict of either policy is unknown is not compared,
// and their number is printed. The exit status is 0 when no difference is
// found, 1 when there is one or an event could not be compared.
//
// The exit status is 0 on success, 1 when a policy has errors, an event
// fails or has an unknown verdict, or the coverage is under the limit, and 2
// for a usage error or a file that cannot be read or parsed.
package main
