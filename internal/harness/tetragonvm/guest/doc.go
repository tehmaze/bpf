// Package guest is the driver that runs inside the Tetragon VM harness's
// qemu guest.
//
// The guest init (cmd/bpf-loadcheck-init) starts the driver as its test
// binary. The driver reads a [Config] and a scenario from the initramfs,
// prepares the few things Tetragon expects from a host (state directories,
// the loopback interface), and then:
//
//  1. starts the parents of the scenario and its early steps, which are there
//     before the agent;
//  2. starts the tetragon agent with the policy under test, its log in
//     agent.log and its JSON events in export.json;
//  3. waits for the agent log to show the readiness marker;
//  4. runs the scenario steps one at a time, recording how each process ended;
//  5. stops the agent with SIGTERM, so that it flushes the export file.
//
// The files the host collects afterwards are in [Config.OutDir]: export.json,
// agent.log, outcomes.json and, when asked for, the agent's --help text.
// The driver exits with 0 when it completed the run, whatever the policy did
// to the steps; a driver failure is recorded in the outcomes and makes the
// exit status 1.
package guest
