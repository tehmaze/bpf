// Command tetragonvm-record runs one TracingPolicy and scenario against the
// real Tetragon agent in a qemu guest and writes what it recorded.
//
// It fetches the pinned Tetragon release and kernel into the user cache on
// first use, so it needs the network then. Run it from the repository root:
//
//	go run ./internal/tetragonvm/cmd/tetragonvm-record \
//	    -policy p.yaml -scenario s.yaml -out build/tetragonvm/smoke
//
// The output directory gets export.json (the agent's JSON events),
// agent.log, outcomes.json (per step: argv, pid, exit status or signal, the
// helper's ret and errno), console.log and meta.json.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/tehmaze/bpf/internal/tetragonvm"
	"github.com/tehmaze/bpf/internal/tetragonvm/guest"
	"github.com/tehmaze/bpf/internal/tetragonvm/scenario"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tetragonvm-record", flag.ContinueOnError)
	fs.SetOutput(stderr)
	policy := fs.String("policy", "", "TracingPolicy YAML file")
	scen := fs.String("scenario", "", "scenario YAML file")
	out := fs.String("out", "", "output directory")
	kernel := fs.String("kernel", "6.12", "pinned kernel series")
	kernelImage := fs.String("kernel-image", "", "boot this bzImage instead of a pinned kernel")
	kernelCache := fs.String("kernel-cache", "", "kernel cache directory (default <user cache>/bpf/vmrun)")
	release := fs.String("release", tetragonvm.DefaultRelease, "Tetragon release tag")
	releaseCache := fs.String("release-cache", "", "Tetragon cache directory (default <user cache>/bpf/tetragon)")
	accel := fs.String("accel", "auto", "auto, kvm or tcg")
	timeout := fs.Duration("timeout", 10*time.Minute, "bound for the whole VM run, boot included")
	mem := fs.String("mem", "", "guest memory (default 3G)")
	cpus := fs.Int("cpus", 0, "guest CPUs (default 2)")
	qemu := fs.String("qemu", "", "qemu-system-x86_64 binary")
	logLevel := fs.String("agent-log-level", "info", "agent --log-level")
	help := fs.Bool("agent-help", false, "also record tetragon --help")
	var extra listFlag
	fs.Var(&extra, "agent-arg", "extra agent flag, e.g. --disable-kprobe-multi (repeatable)")
	verbose := fs.Bool("v", false, "show the guest console")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *policy == "" || *scen == "" || *out == "" {
		_, _ = fmt.Fprintln(stderr, "tetragonvm-record: -policy, -scenario and -out are required")
		return 2
	}
	pol, err := os.ReadFile(*policy)
	if err != nil {
		return fail(stderr, err)
	}
	raw, err := os.ReadFile(*scen)
	if err != nil {
		return fail(stderr, err)
	}
	sc, err := scenario.Parse(raw)
	if err != nil {
		return fail(stderr, err)
	}
	cfg := tetragonvm.Config{
		Kernel: *kernel, KernelImage: *kernelImage, KernelCache: *kernelCache,
		Release: *release, ReleaseCache: *releaseCache,
		Policy: pol, Scenario: sc,
		Agent:   guest.Config{LogLevel: *logLevel, Help: *help, ExtraArgs: extra},
		Timeout: *timeout, Accel: *accel, Memory: *mem, CPUs: *cpus, QEMU: *qemu,
	}
	if *verbose {
		cfg.Console = stderr
	}
	res, err := tetragonvm.Run(ctx, cfg)
	if res != nil {
		if werr := write(*out, res); werr != nil {
			_, _ = fmt.Fprintln(stderr, "tetragonvm-record:", werr)
		}
	}
	if err != nil {
		return fail(stderr, err)
	}
	m := res.Meta
	_, _ = fmt.Fprintf(stdout, "kernel %s (%s), accel %s, boot %.1fs, agent start %.1fs, total %.1fs, %d events\n",
		m.KernelRelease, m.KernelTag, m.Accel, m.BootSeconds, m.AgentStartSeconds, m.TotalSeconds, len(res.Export))
	for _, s := range res.Outcomes.Steps {
		r := "no report"
		if s.Result != nil {
			r = fmt.Sprintf("ret=%d errno=%d %s", s.Result.Ret, s.Result.Errno, s.Result.ErrName)
		}
		_, _ = fmt.Fprintf(stdout, "  %-24s pid %-4d exit %-3d signal %-8s %s\n", s.Name, s.PID, s.ExitCode, s.Signal, r)
	}
	return 0
}

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, " ") }
func (l *listFlag) Set(s string) error { *l = append(*l, s); return nil }

func fail(stderr io.Writer, err error) int {
	_, _ = fmt.Fprintln(stderr, "tetragonvm-record:", err)
	return 1
}

func write(dir string, r *tetragonvm.Result) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	files := map[string][]byte{
		guest.ExportFile:   r.ExportRaw,
		guest.AgentLogFile: []byte(r.AgentLog),
		"console.log":      []byte(r.Console),
	}
	if r.Help != "" {
		files[guest.HelpFile] = []byte(r.Help)
	}
	if r.Outcomes != nil {
		b, err := json.MarshalIndent(r.Outcomes, "", "  ")
		if err != nil {
			return err
		}
		files[guest.OutcomesFile] = append(b, '\n')
	}
	meta, err := json.MarshalIndent(r.Meta, "", "  ")
	if err != nil {
		return err
	}
	files["meta.json"] = append(meta, '\n')
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			return err
		}
	}
	return nil
}
