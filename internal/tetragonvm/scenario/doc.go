// Package scenario defines the scenario format of the Tetragon VM harness and
// the outcomes the guest driver records while it runs one.
//
// A scenario is a YAML document that lists steps. Each step runs one of the
// workload helper binaries (the tvw command) with a subcommand that performs a
// single syscall-level action and reports its return value and errno as one
// line of JSON. The driver in the guest runs the steps in order while Tetragon
// is loaded with the policy under test, and records for each step the argv,
// the pid, how the process ended (exit status or killing signal) and the
// helper's report.
//
//	name: smoke
//	agent_args: [--disable-kprobe-multi]   # extra tetragon flags
//	settle: 500ms      # wait after Tetragon is ready, before the first step
//	drain: 1s          # wait after the last step, before Tetragon is stopped
//	steps:
//	  - name: write-matching-binary
//	    bin: /usr/bin/tvw          # default: the first of HelperPaths
//	    args: [write, /tmp/out, hello]
//	    after: 300ms               # wait after the step (default 300ms)
//	    timeout: 10s               # kill the step after this (default 10s)
//	    uid: 1000                  # optional credentials for the step
//	    gid: 1000
//
// Unknown keys are an error. Every bin must be one of [HelperPaths], the guest
// paths of identical copies of the helper, so that a policy can tell the steps
// apart with matchBinaries. Durations use the [time.ParseDuration] syntax.
//
// The helper subcommands are listed in the workload package. The outcomes are
// written by the guest as JSON ([Outcomes]) and read back with
// [ReadOutcomes].
package scenario
