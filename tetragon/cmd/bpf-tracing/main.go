package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"

	"github.com/tehmaze/bpf/tetragon"
)

const usage = `usage: bpf-tracing COMMAND [flags] [FILE...]

commands:
  validate   parse TracingPolicy files and print their diagnostics
  test       check recorded or hand-written events against a policy
  explain    show how a policy decides on each event
  coverage   report which parts of a policy the events exercise
  lint       check a policy against a recorded kernel profile
  diff       look for events on which two policies act differently
  version    print the version

flags (all commands that read a policy):
  -release REL        Tetragon release to check against: v1.8.0 (default), v1.7.1
                      or v1.7.0
  -allow-unsupported  turn the errors for what is not evaluated (USDT, some
                      filters) into warnings

flags (validate):
  -W                  print all warnings; those for what is not evaluated are
                      printed without it

flags (test, explain, coverage):
  -policy FILE        the policy; repeat the flag for several
  -format FORMAT      read every events file as export or fixtures, instead of
                      going by the extension (.json and .jsonl are exports,
                      .yaml and .yml fixtures; "-" is an export on standard input)
  -no-kprobe-multi    the agent ran with --disable-kprobe-multi (or on a kernel
                      before 5.18), which changes how matchBinaries is shared
                      between the kprobes of a policy
  -no-uprobe-multi    the same for uprobes and USDT probes: the agent ran with
                      --disable-uprobe-multi, on a kernel before 6.6, or on arm64

flags (test):
  -all-policies       check exported events against every policy, not only the
                      one named in the event
  -v                  print every event, not only the failures
  -explain            print the explanation under each failure

flags (explain):
  -event N            only the Nth event, counted from 1
  -name NAME          only the events with this name (fixtures)

flags (diff):
  -no-kprobe-multi    as for test
  -no-uprobe-multi    as for test
  -max N              cap on the events generated per hook (default 200)
  -v                  print the number of events and the skipped filters

flags (coverage):
  -json               write JSON instead of text
  -min RATIO          exit 1 when less than RATIO (0 to 1) of the items fired
  -min-kind K=RATIO   exit 1 when less than RATIO of the items of kind K fired;
                      kinds are hook, selector, value, filter, binary and
                      action; separate several with commas

flags (lint):
  -profile NAME       the recorded kernel to check against; names both the
                      kernel facts and the features profile
  -kernel-profile FILE  read the kernel facts from FILE instead of NAME
  -features NAME      use this features profile instead of NAME
  -no-kprobe-multi    the agent attaches kprobes one by one
  -binary PATH=FILE   FILE is the binary that the USDT probes of the policy name
                      as PATH; repeat the flag for several
  -W                  print all warnings; those for what is not evaluated or
                      cannot be told from the kernel's data are printed without it
`

const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		sayRaw(stderr, usage)

		return exitUsage
	}

	switch cmd := args[0]; cmd {
	case "validate":
		return runValidate(args[1:], stdout, stderr)
	case "test":
		return runTest(args[1:], stdin, stdout, stderr)
	case "explain":
		return runExplain(args[1:], stdin, stdout, stderr)
	case "coverage":
		return runCoverage(args[1:], stdin, stdout, stderr)
	case "lint":
		return runLint(args[1:], stdout, stderr)
	case "diff":
		return runDiff(args[1:], stdout, stderr)
	case "version", "-version", "--version":
		sayln(stdout, "bpf-tracing", version())

		return exitOK
	case "-h", "-help", "--help", "help":
		sayRaw(stdout, usage)

		return exitOK
	default:
		say(stderr, "bpf-tracing: unknown command %q\n\n%s", cmd, usage)

		return exitUsage
	}
}

func version() string {
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" {
		return bi.Main.Version
	}

	return "(devel)"
}

// listFlag is a flag that may be given more than once.
type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }

func (l *listFlag) Set(s string) error {
	*l = append(*l, s)

	return nil
}

// common holds the flags that every command shares.
type common struct {
	release          string
	allowUnsupported bool
	policies         listFlag
	format           string
	noKprobeMulti    bool
	noUprobeMulti    bool
}

func (c *common) register(fs *flag.FlagSet, withPolicy bool) {
	fs.StringVar(&c.release, "release", "", "Tetragon `RELEASE` to check against")
	fs.BoolVar(&c.allowUnsupported, "allow-unsupported", false, "report unsupported parts as warnings")

	if withPolicy {
		fs.Var(&c.policies, "policy", "the policy `FILE` (repeatable)")
		fs.StringVar(&c.format, "format", "", "events file format: export or fixtures")
		fs.BoolVar(&c.noKprobeMulti, "no-kprobe-multi", false, "the agent attaches kprobes one by one (--disable-kprobe-multi)")
		fs.BoolVar(&c.noUprobeMulti, "no-uprobe-multi", false, "the agent attaches uprobes and USDT probes one by one (--disable-uprobe-multi)")
	}
}

// check validates the flags that do not depend on a file.
func (c *common) check(needPolicy bool) error {
	if c.release != "" && !tetragon.Release(c.release).Supported() {
		return fmt.Errorf("-release: unknown release %q (known: %v)", c.release, tetragon.Releases)
	}

	switch c.format {
	case "", formatExport, formatFixtures:
	default:
		return fmt.Errorf("-format: %q is neither %s nor %s", c.format, formatExport, formatFixtures)
	}

	if needPolicy && len(c.policies) == 0 {
		return fmt.Errorf("no policy: give one with -policy FILE")
	}

	return nil
}

func (c *common) options(file string) tetragon.ParseOptions {
	return tetragon.ParseOptions{
		File:             file,
		Release:          tetragon.Release(c.release),
		AllowUnsupported: c.allowUnsupported,
	}
}

// parseFlags parses args into fs. The second result is false when the caller
// must return the exit code: 0 for -h, 2 for a bad flag.
func parseFlags(fs *flag.FlagSet, args []string) (code int, ok bool) {
	fs.Usage = func() {}

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp { //nolint:errorlint // flag returns the sentinel itself.
			return exitOK, false
		}

		return exitUsage, false
	}

	return exitOK, true
}

func say(w io.Writer, format string, args ...any) { _, _ = fmt.Fprintf(w, format, args...) }

func sayln(w io.Writer, args ...any) { _, _ = fmt.Fprintln(w, args...) }

func sayRaw(w io.Writer, args ...any) { _, _ = fmt.Fprint(w, args...) }
