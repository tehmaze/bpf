// Package steps runs the processes of a scenario in the guest.
//
// [Start] runs a step as a child of the caller. A step can also be the child
// of a parent of the scenario, a copy of the helper that is started before the
// agent and stays: [Serve] is that parent, and [Host] talks to it over its
// standard input and output, one JSON document per line.
//
// An early step starts before the agent too. Its command line begins with the
// subcommand gate, which waits for the end of its standard input before it does
// anything, and [Proc.Wait] ends that input.
package steps
