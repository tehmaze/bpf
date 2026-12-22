package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/tehmaze/bpf/kernel"
	"github.com/tehmaze/bpf/kernel/symbols"
	"github.com/tehmaze/bpf/tetragon"
	"github.com/tehmaze/bpf/tetragon/lint"
)

func runLint(args []string, stdout, stderr io.Writer) int {
	var (
		c             common
		warnings      bool
		profile       string
		kernelProfile string
		featuresName  string
		noKprobeMulti bool
		binaryFiles   listFlag
	)

	fs := flag.NewFlagSet("bpf-tracing lint", flag.ContinueOnError)
	fs.SetOutput(stderr)
	c.register(fs, false)
	fs.BoolVar(&warnings, "W", false, "print warnings besides errors")
	fs.StringVar(&profile, "profile", "", "the recorded kernel `NAME`")
	fs.StringVar(&kernelProfile, "kernel-profile", "", "read the kernel facts from this `FILE` instead of the profile NAME")
	fs.StringVar(&featuresName, "features", "", "use the features profile `NAME` instead of the profile NAME")
	fs.BoolVar(&noKprobeMulti, "no-kprobe-multi", false, "the agent attaches kprobes one by one (--disable-kprobe-multi)")
	fs.Var(&binaryFiles, "binary", "`PATH=FILE`: the binary that the USDT probes of the policy name as PATH is FILE (repeatable)")

	if code, ok := parseFlags(fs, args); !ok {
		return code
	}

	if err := c.check(false); err != nil {
		say(stderr, "bpf-tracing: %v\n", err)

		return exitUsage
	}

	if fs.NArg() == 0 {
		say(stderr, "bpf-tracing: lint: no policy files\n")

		return exitUsage
	}

	if profile == "" && (kernelProfile == "" || featuresName == "") {
		say(stderr, "bpf-tracing: lint: no kernel: give one with -profile NAME\n")

		return exitUsage
	}

	binaries, closeBinaries, err := openBinaries(binaryFiles)
	if err != nil {
		say(stderr, "bpf-tracing: lint: %v\n", err)

		return exitUsage
	}
	defer closeBinaries()

	kern, err := loadKernel(profile, kernelProfile)
	if err != nil {
		say(stderr, "bpf-tracing: lint: %v\n", err)

		return exitUsage
	}

	own := featuresName == ""
	if own {
		featuresName = profile
	}

	feat, err := kernel.Profile(featuresName)
	if own && errors.Is(err, kernel.ErrUnknownProfile) {
		say(stderr, "bpf-tracing: lint: the features of kernel %s are not recorded; -features NAME takes those of another profile, which can differ\n", profile)

		return exitUsage
	}

	if err != nil {
		say(stderr, "bpf-tracing: lint: %v\n", err)

		return exitUsage
	}

	status := exitOK

	for _, f := range fs.Args() {
		ps, err := tetragon.ParseFile(f, c.options(f))

		var ds tetragon.Diagnostics

		switch {
		case err == nil:
			for _, p := range ps {
				ds = append(ds, p.Diagnostics...)
			}
		case errors.As(err, &ds):
		default:
			say(stderr, "bpf-tracing: %v\n", err)

			status = exitUsage

			continue
		}

		for _, d := range ds {
			if shown(d, warnings) {
				sayln(stdout, d.String())
			}
		}

		if ds.HasErrors() {
			// A policy that does not parse has nothing to lint.
			if status == exitOK {
				status = exitError
			}

			continue
		}

		findings := lint.Lint(ps, kern, feat, lint.LintOptions{NoKprobeMulti: noKprobeMulti, Binaries: binaries})

		for _, fd := range findings {
			if fd.Severity == lint.SeverityError {
				if status == exitOK {
					status = exitError
				}
			} else if !warnings && !fd.Unknown {
				continue
			}

			sayln(stdout, formatFinding(fd))
		}
	}

	return status
}

// openBinaries opens the files of the -binary flags, by the path in the policy.
func openBinaries(flags []string) (map[string]io.ReaderAt, func(), error) {
	files := map[string]io.ReaderAt{}

	var open []*os.File

	closeAll := func() {
		for _, f := range open {
			_ = f.Close()
		}
	}

	for _, s := range flags {
		path, file, ok := strings.Cut(s, "=")
		if !ok || path == "" || file == "" {
			closeAll()

			return nil, nil, fmt.Errorf("-binary %q is not PATH=FILE", s)
		}

		f, err := os.Open(file) //nolint:gosec // the user names the file.
		if err != nil {
			closeAll()

			return nil, nil, err
		}

		open = append(open, f)
		files[path] = f
	}

	return files, closeAll, nil
}

// loadKernel returns the kernel profile from file if given, else the embedded
// profile name.
func loadKernel(name, file string) (*symbols.Profile, error) {
	if file == "" {
		return symbols.Load(name)
	}

	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}

	defer func() { _ = f.Close() }()

	p, err := symbols.ReadProfile(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}

	return p, nil
}

// formatFinding prints "error policy/hook: message", or "error policy:
// message" for a finding about the whole policy.
func formatFinding(f lint.Finding) string {
	where := f.Policy
	if f.Hook != "" {
		where += "/" + f.Hook
	}

	return fmt.Sprintf("%s %s: %s", f.Severity, where, f.Message)
}
