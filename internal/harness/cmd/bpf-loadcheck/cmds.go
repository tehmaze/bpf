package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/tehmaze/bpf/internal/harness/rootdir"
	"github.com/tehmaze/bpf/internal/harness/vmrun"
)

// dumpEnv names the directory in the guest where the tests are asked to
// record the verifier logs they see; guestDump is the directory used.
const (
	dumpEnv   = "LOADCHECK_DUMP_LOGS"
	guestDump = "/tmp/loadcheck-logs"
)

// guestResults is where the test binary is told to write its results in the
// guest.
const guestResults = "/tmp/loadcheck-results.jsonl"

// newRegistry is replaced by tests.
var newRegistry = vmrun.NewRegistry

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(s string) error { *l = append(*l, strings.Split(s, ",")...); return nil }

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("bpf-loadcheck "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func loadKernels(file string) ([]vmrun.Kernel, error) {
	if file == "" {
		return vmrun.Kernels()
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	return vmrun.ParseKernels(string(raw))
}

func cmdList(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("list", stderr)
	file := fs.String("kernels", "", "kernels file (default: the one compiled in)")
	profiles := fs.Bool("profiles", false, "list the names of the feature profiles of the kernels instead")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	ks, err := loadKernels(*file)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
		return exitUsage
	}
	if *profiles {
		for _, n := range vmrun.ProfileNames(ks) {
			_, _ = fmt.Fprintln(stdout, n)
		}
		return exitOK
	}
	for _, k := range ks {
		_, _ = fmt.Fprintf(stdout, "%-5s %-9s %s\n", k.Version, k.Tag, k.Digest)
	}
	return exitOK
}

func cmdRefresh(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("refresh", stderr)
	root := rootdir.Flag(fs)
	file := fs.String("file", "internal/harness/vmrun/kernels.txt", "kernels file to rewrite")
	var add listFlag
	fs.Var(&add, "add", "extra series to pin, e.g. 6.7 (repeatable or comma separated)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if err := rootdir.Check(*root); err != nil {
		_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
		return exitUsage
	}
	*file = rootdir.Join(*root, *file)
	old, err := loadKernels(*file)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
		return exitUsage
	}
	seen := map[string]bool{}
	var series []string
	for _, k := range old {
		seen[k.Version] = true
		series = append(series, k.Version)
	}
	for _, s := range add {
		if !seen[s] {
			seen[s] = true
			series = append(series, s)
		}
	}
	fresh, err := vmrun.Refresh(ctx, newRegistry(), series)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
		return exitUsage
	}
	prev := map[string]vmrun.Kernel{}
	for _, k := range old {
		prev[k.Version] = k
	}
	for _, k := range fresh {
		switch p, ok := prev[k.Version]; {
		case !ok:
			_, _ = fmt.Fprintf(stdout, "%-5s new      %s\n", k.Version, k.Tag)
		case p.Digest != k.Digest:
			_, _ = fmt.Fprintf(stdout, "%-5s %s -> %s\n", k.Version, p.Tag, k.Tag)
		}
	}
	out := vmrun.FormatKernels(sortedKernels(fresh))
	if err := os.WriteFile(*file, []byte(out), 0o644); err != nil {
		_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
		return exitUsage
	}
	_, _ = fmt.Fprintf(stdout, "wrote %s (%d kernels)\n", *file, len(fresh))
	return exitOK
}

func sortedKernels(ks []vmrun.Kernel) []vmrun.Kernel {
	parsed, err := vmrun.ParseKernels(vmrun.FormatKernels(ks))
	if err != nil {
		return ks
	}
	return parsed
}

func cmdMatrix(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("matrix", stderr)
	dir := fs.String("results", "build/loadcheck", "directory with <series>.jsonl and <series>.json files")
	failDis := fs.Bool("fail-disagreements", true, "exit non-zero if a check disagrees with its predicted since")
	all := fs.Bool("all", false, "list every check, not only those with a prediction or differing results")
	failTests := fs.Bool("fail-tests", true, "exit non-zero if a test binary failed on any kernel")
	format := fs.String("format", "text", "output format: text or markdown (for a GitHub job summary)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if *format != "text" && *format != "markdown" {
		_, _ = fmt.Fprintf(stderr, "bpf-loadcheck: unknown -format %q (want text or markdown)\n", *format)
		return exitUsage
	}
	runs, err := vmrun.LoadDir(*dir)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
		return exitUsage
	}
	if len(runs) == 0 {
		_, _ = fmt.Fprintf(stderr, "bpf-loadcheck: no results in %s\n", *dir)
		return exitUsage
	}
	m := vmrun.Aggregate(runs)
	write := m.Write
	if *format == "markdown" {
		write = m.WriteMarkdown
	}
	if err := write(stdout, *all); err != nil {
		_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
		return exitUsage
	}
	code := exitOK
	if n := m.Disagreements(); n > 0 && *failDis {
		_, _ = fmt.Fprintf(stderr, "bpf-loadcheck: %d disagreement(s)\n", n)
		code = exitFindings
	}
	if n := len(m.EmptyRuns()); n > 0 && *failTests {
		_, _ = fmt.Fprintf(stderr, "bpf-loadcheck: %d kernel(s) produced no conclusive result\n", n)
		code = exitFindings
	}
	if n := len(m.FailedRuns()); n > 0 && *failTests {
		_, _ = fmt.Fprintf(stderr, "bpf-loadcheck: test binary failed on %d kernel(s)\n", n)
		code = exitFindings
	}
	return code
}

type runOpts struct {
	kernels    listFlag
	all        bool
	testBinary string
	initBinary string
	out        string
	cache      string
	kernelFile string
	qemu       string
	mem        string
	cpus       int
	accel      string
	timeout    time.Duration
	jobs       int
	verbose    bool
	quiet      bool
	data       listFlag
	env        listFlag
	workdir    string
	cmdline    []string
	dumpLogs   string
	args       []string
}

func parseRun(args []string, stderr io.Writer) (*runOpts, int) {
	o := &runOpts{}
	fs := newFlagSet("run", stderr)
	fs.Var(&o.kernels, "kernel", "kernel series to boot, e.g. 6.1 (repeatable or comma separated)")
	fs.BoolVar(&o.all, "all", false, "boot every pinned kernel")
	fs.StringVar(&o.testBinary, "test-binary", "", "static linux/amd64 test binary to run in the guest (required)")
	fs.StringVar(&o.initBinary, "init-binary", "", "guest init binary (default: built from cmd/bpf-loadcheck-init)")
	fs.StringVar(&o.out, "out", "build/loadcheck", "directory for results, console logs and summaries")
	cache, _ := os.UserCacheDir()
	fs.StringVar(&o.cache, "cache", filepath.Join(cache, "bpf-loadcheck"), "kernel image cache directory")
	fs.StringVar(&o.kernelFile, "kernels", "", "kernels file (default: the one compiled in)")
	fs.StringVar(&o.qemu, "qemu", "", "qemu-system-x86_64 binary (default: from PATH)")
	fs.StringVar(&o.mem, "mem", "1G", "guest memory")
	fs.IntVar(&o.cpus, "cpus", 2, "guest CPUs")
	fs.StringVar(&o.accel, "accel", "auto", "accelerator: auto, kvm or tcg")
	fs.DurationVar(&o.timeout, "timeout", 20*time.Minute, "limit per kernel, boot included")
	fs.IntVar(&o.jobs, "j", 1, "kernels to run at once")
	fs.Var(&o.data, "data", "directory to copy into the guest, as path (relative to the current directory; placed at /src/path) or host:guest (repeatable)")
	fs.Var(&o.env, "env", "KEY=VALUE for the test binary (repeatable)")
	fs.StringVar(&o.workdir, "workdir", "", "working directory of the test binary in the guest (default /)")
	fs.Func("cmdline", "extra kernel command-line argument, appended after the fixed ones, e.g. lsm=lockdown,bpf (repeatable; commas are kept)", func(v string) error {
		o.cmdline = append(o.cmdline, v)
		return nil
	})
	fs.StringVar(&o.dumpLogs, "dump-logs", "", "directory to receive the verifier logs the tests record (needs a loadcheck that honours "+dumpEnv+"); each kernel gets a subdirectory")
	fs.BoolVar(&o.verbose, "v", false, "stream the guest console")
	fs.BoolVar(&o.quiet, "q", false, "print only the summary line of each kernel, no progress")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, exitOK
		}
		return nil, exitUsage
	}
	o.args = fs.Args()
	if len(o.args) == 0 {
		o.args = []string{"-test.v", "-test.short"}
	}
	switch {
	case o.testBinary == "":
		_, _ = fmt.Fprintln(stderr, "bpf-loadcheck run: -test-binary is required")
		return nil, exitUsage
	case o.all == (len(o.kernels) > 0):
		_, _ = fmt.Fprintln(stderr, "bpf-loadcheck run: give -all or at least one -kernel, not both or neither")
		return nil, exitUsage
	case o.jobs < 1:
		_, _ = fmt.Fprintln(stderr, "bpf-loadcheck run: -j must be at least 1")
		return nil, exitUsage
	}
	if _, err := parseMounts(o.data); err != nil {
		_, _ = fmt.Fprintln(stderr, "bpf-loadcheck run:", err)
		return nil, exitUsage
	}
	return o, -1
}

// parseMounts reads the -data flags.
func parseMounts(specs []string) ([]vmrun.Mount, error) {
	var out []vmrun.Mount
	for _, s := range specs {
		host, guest, ok := strings.Cut(s, ":")
		if !ok {
			if filepath.IsAbs(s) {
				return nil, fmt.Errorf("-data %s: an absolute path needs a guest path, as host:guest", s)
			}
			host, guest = s, "/src/"+filepath.ToSlash(filepath.Clean(s))
		}
		if host == "" || guest == "" {
			return nil, fmt.Errorf("-data %q: empty path", s)
		}
		out = append(out, vmrun.Mount{Host: host, Guest: guest})
	}
	return out, nil
}

func cmdRun(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if code, ok := runProfiles(ctx, args, stdout, stderr); ok {
		return code
	}
	o, code := parseRun(args, stderr)
	if o == nil {
		return code
	}
	pinned, err := loadKernels(o.kernelFile)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
		return exitUsage
	}
	var todo []vmrun.Kernel
	if o.all {
		todo = pinned
	} else {
		for _, v := range o.kernels {
			k, err := vmrun.Find(pinned, v)
			if err != nil {
				_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
				return exitUsage
			}
			todo = append(todo, k)
		}
	}
	if err := os.MkdirAll(o.out, 0o755); err != nil {
		_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
		return exitUsage
	}
	if o.initBinary == "" {
		dir, err := os.MkdirTemp("", "bpf-loadcheck-init-")
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
			return exitUsage
		}
		defer func() { _ = os.RemoveAll(dir) }()
		o.initBinary = filepath.Join(dir, "init")
		if err := buildInit(ctx, o.initBinary); err != nil {
			_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
			return exitUsage
		}
	}

	var (
		mu      sync.Mutex // guards failed and the writes to stdout
		failed  int
		wg      sync.WaitGroup
		sem     = make(chan struct{}, o.jobs)
		reg     = newRegistry()
		regOnce sync.Mutex // the registry caches its token
	)
	for _, k := range todo {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			var progress *progressWriter
			if !o.quiet && !o.verbose {
				progress = &progressWriter{mu: &mu, w: stdout, prefix: k.Version + "| "}
				progress.say("fetching ci-kernels:%s", k.Tag)
			}
			regOnce.Lock()
			vmlinuz, err := reg.FetchKernel(ctx, k, "amd64", o.cache)
			regOnce.Unlock()
			var sum vmrun.RunSummary
			if err != nil {
				sum = vmrun.RunSummary{Series: k.Version, Tag: k.Tag, Error: "fetch kernel: " + err.Error()}
			} else {
				sum = runOne(ctx, o, k, vmlinuz, stderr, progress)
			}
			writeSummary(o.out, sum)
			mu.Lock()
			defer mu.Unlock()
			printSummary(stdout, sum)
			if sum.Failed() {
				failed++
			}
		}()
	}
	wg.Wait()
	if failed > 0 {
		_, _ = fmt.Fprintf(stderr, "bpf-loadcheck: test binary failed on %d of %d kernel(s)\n", failed, len(todo))
		return exitFindings
	}
	return exitOK
}

// guestEnv is the environment of the test binary in the guest: where to write
// the results, and the promise that the kernel is disposable, which the
// selftest corpus (it can crash a kernel) insists on, followed by the
// variables the user asked for.
func guestEnv(extra []string) []string {
	return append([]string{"LOADCHECK_RESULTS=" + guestResults, "LOADCHECK_DISPOSABLE_KERNEL=1"}, extra...)
}

// runOne boots one kernel. A non-nil progress gets the start and end of each
// top-level test, filtered from the console.
func runOne(ctx context.Context, o *runOpts, k vmrun.Kernel, vmlinuz string, stderr io.Writer, progress *progressWriter) vmrun.RunSummary {
	sum := vmrun.RunSummary{Series: k.Version, Tag: k.Tag}
	mounts, _ := parseMounts(o.data) // checked when the flags were parsed
	cfg := vmrun.Config{
		QEMU:       o.qemu,
		Kernel:     vmlinuz,
		InitBinary: o.initBinary,
		TestBinary: o.testBinary,
		Args:       o.args,
		Env:        guestEnv(o.env),
		Dir:        o.workdir,
		Cmdline:    o.cmdline,
		Data:       mounts,
		Files:      []string{guestResults},
		Memory:     o.mem,
		CPUs:       o.cpus,
		Accel:      o.accel,
		Timeout:    o.timeout,
		LogPath:    filepath.Join(o.out, k.Version+".console.log"),
	}
	if o.dumpLogs != "" {
		cfg.Env = append(cfg.Env, dumpEnv+"="+guestDump)
		cfg.Dirs = []string{guestDump}
	}
	switch {
	case o.verbose:
		cfg.Console = prefixWriter{w: stderr, prefix: k.Version + "| "}
	case progress != nil:
		progress.say("booting %s, timeout %s", accelText(o.accel), o.timeout)
		cfg.Console = progress
	}
	res, err := vmrun.Run(ctx, cfg)
	if res != nil {
		sum.Accel = res.Accel
		sum.BootSeconds = res.Boot.Seconds()
		sum.RunSeconds = res.Total.Seconds()
		sum.TimedOut = res.TimedOut
		if c := res.Console; c != nil {
			sum.Started, sum.Release = c.Started, c.Release
			sum.Exited, sum.ExitCode, sum.ExitMessage = c.Exited, c.ExitCode, c.ExitMessage
			results := c.Files[guestResults]
			if msg := c.FileErrors[guestResults]; msg != "" && sum.Error == "" {
				sum.Error = "results file damaged: " + msg
			}
			_ = os.WriteFile(filepath.Join(o.out, k.Version+".jsonl"), results, 0o644)
			if o.dumpLogs != "" {
				if err := saveDump(filepath.Join(o.dumpLogs, k.Version), c); err != nil && sum.Error == "" {
					sum.Error = "save logs: " + err.Error()
				}
			}
			if log, rerr := os.ReadFile(cfg.LogPath); rerr == nil {
				sum.Pass, sum.Fail, sum.Skip = vmrun.CountTests(log)
			}
		}
	}
	if err != nil {
		sum.Error = err.Error()
	}
	return sum
}

// accelText says in words what a run with -accel accel boots under.
func accelText(accel string) string {
	switch a, err := vmrun.ResolveAccel(accel); {
	case err != nil:
		return "with unknown accelerator " + accel
	case a == "kvm":
		return "under KVM (hardware virtualisation)"
	default:
		return "under TCG (software emulation, much slower than KVM)"
	}
}

// saveDump writes the files the guest sent from its dump directory.
func saveDump(dir string, c *vmrun.Console) error {
	for name, data := range c.Files {
		rel, ok := strings.CutPrefix(name, guestDump+"/")
		if !ok || !filepath.IsLocal(rel) {
			continue
		}
		dst := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(dst, data, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func writeSummary(dir string, s vmrun.RunSummary) {
	raw, err := vmrun.MarshalSummary(s)
	if err == nil {
		_ = os.WriteFile(filepath.Join(dir, s.Series+".json"), raw, 0o644)
	}
}

func printSummary(w io.Writer, s vmrun.RunSummary) {
	status := "ok"
	if s.Failed() {
		status = "FAIL: " + s.Why()
	}
	rel := s.Release
	if rel == "" {
		rel = s.Tag
	}
	_, _ = fmt.Fprintf(w, "%-5s %-10s %-3s boot %5.1fs  total %6.1fs  tests pass %d fail %d skip %d  %s\n",
		s.Series, rel, s.Accel, s.BootSeconds, s.RunSeconds, s.Pass, s.Fail, s.Skip, status)
}

// buildInit cross-compiles the guest init in the harness module, found from
// the working directory (see [rootdir.Harness]); a run from elsewhere passes
// -init-binary.
func buildInit(ctx context.Context, dest string) error {
	return buildGuest(ctx, rootdir.Harness(""), "amd64", dest, "github.com/tehmaze/bpf/internal/harness/cmd/bpf-loadcheck-init")
}

// prefixWriter prefixes each console line, so parallel kernels can be told
// apart.
type prefixWriter struct {
	w      io.Writer
	prefix string
}

func (p prefixWriter) Write(b []byte) (int, error) {
	for _, l := range strings.SplitAfter(string(b), "\n") {
		if l == "" {
			continue
		}
		if _, err := io.WriteString(p.w, p.prefix+l); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}

// progressWriter passes on the lines of a console that mark the start and end
// of a top-level test ("=== RUN   TestX", "--- PASS: TestX (1.0s)"), so that a
// long run shows what it is working on without the full console of -v. The
// lines are prefixed, and written under mu, as parallel kernels share w.
type progressWriter struct {
	mu     *sync.Mutex
	w      io.Writer
	prefix string
	buf    []byte
}

func (p *progressWriter) Write(b []byte) (int, error) {
	p.buf = append(p.buf, b...)
	for {
		i := bytes.IndexByte(p.buf, '\n')
		if i < 0 {
			return len(b), nil
		}
		line := string(p.buf[:i+1])
		p.buf = p.buf[i+1:]
		if !isProgressLine(line) {
			continue
		}
		p.mu.Lock()
		_, err := io.WriteString(p.w, p.prefix+line)
		p.mu.Unlock()
		if err != nil {
			return 0, err
		}
	}
}

// say writes a message of the run itself.
func (p *progressWriter) say(format string, args ...any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, _ = fmt.Fprintf(p.w, p.prefix+format+"\n", args...)
}

// isProgressLine reports whether a console line is a "go test -v" line of a
// top-level test. Subtests are indented or have a slash in their name, and are
// left out.
func isProgressLine(line string) bool {
	for _, p := range []string{"=== RUN ", "--- PASS: ", "--- FAIL: ", "--- SKIP: "} {
		if rest, ok := strings.CutPrefix(line, p); ok {
			name, _, _ := strings.Cut(strings.TrimLeft(rest, " "), " ")
			name = strings.TrimSpace(name)
			return name != "" && !strings.Contains(name, "/")
		}
	}
	return false
}
