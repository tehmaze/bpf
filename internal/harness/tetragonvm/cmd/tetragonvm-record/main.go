// Command tetragonvm-record runs one TracingPolicy and scenario against the
// real Tetragon agent in a qemu guest and writes what it recorded.
//
// It fetches the pinned Tetragon release and kernel into the user cache on
// first use, so it needs the network then. Run it from the repository root:
//
//	go run ./internal/harness/tetragonvm/cmd/tetragonvm-record \
//	    -policy p.yaml -scenario s.yaml -out build/tetragonvm/smoke
//
// The output directory gets export.json (the agent's JSON events),
// agent.log, outcomes.json (per step: argv, pid, exit status or signal, the
// helper's ret and errno), console.log and meta.json. With -corpus-out the
// export reduced to the step processes and their children, the outcomes, and
// meta.json without the timings are also written to a second directory.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/tehmaze/bpf/internal/harness/tetragonvm"
	"github.com/tehmaze/bpf/internal/harness/tetragonvm/guest"
	"github.com/tehmaze/bpf/internal/tetragon/scenario"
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
	arch := fs.String("arch", "amd64", "guest architecture: amd64 or arm64")
	kernel := fs.String("kernel", "6.12", "pinned kernel series")
	kernelImage := fs.String("kernel-image", "", "boot this kernel image instead of a pinned kernel")
	distroName := fs.String("distro", "", "boot this kernel of the distro manifest, such as centos-stream-9, instead of a pinned kernel; \"bpf-distro fetch\" gets it")
	distroCache := fs.String("distro-cache", "", "bpf-distro cache directory (default $LOADCHECK_CACHE or <user cache>/bpf-loadcheck)")
	kernelCache := fs.String("kernel-cache", "", "kernel cache directory (default <user cache>/bpf/vmrun)")
	release := fs.String("release", tetragonvm.DefaultRelease, "Tetragon release tag")
	releaseCache := fs.String("release-cache", "", "Tetragon cache directory (default <user cache>/bpf/tetragon)")
	accel := fs.String("accel", "auto", "auto, kvm, hvf (arm64 guest on an arm64 Mac) or tcg")
	timeout := fs.Duration("timeout", 10*time.Minute, "bound for the whole VM run, boot included")
	mem := fs.String("mem", "", "guest memory (default 3G)")
	cpus := fs.Int("cpus", 0, "guest CPUs (default 2)")
	qemu := fs.String("qemu", "", "qemu binary (default qemu-system-x86_64, or qemu-system-aarch64 for -arch arm64)")
	logLevel := fs.String("agent-log-level", "info", "agent --log-level")
	help := fs.Bool("agent-help", false, "also record tetragon --help")
	var extra listFlag
	fs.Var(&extra, "agent-arg", "extra agent flag, e.g. --disable-kprobe-multi (repeatable)")
	verbose := fs.Bool("v", false, "show the guest console")
	corpus := fs.String("corpus-out", "", "also write export.json, reduced to the step processes and their children, outcomes.json and meta.json to this directory")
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
		Arch:   *arch,
		Kernel: *kernel, KernelImage: *kernelImage, KernelCache: *kernelCache,
		Distro: *distroName, DistroCache: *distroCache,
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
	if *corpus != "" && res != nil {
		// A refused policy is a result too: the outcomes carry the error and
		// the agent's own message goes to refusal.txt.
		if werr := writeCorpus(*corpus, res); werr != nil {
			_, _ = fmt.Fprintln(stderr, "tetragonvm-record:", werr)
		}
	}
	if err != nil {
		return fail(stderr, err)
	}
	m := res.Meta
	_, _ = fmt.Fprintf(stdout, "%s kernel %s (%s), accel %s, boot %.1fs, agent start %.1fs, total %.1fs, %d events\n",
		m.Arch, m.KernelRelease, m.KernelTag, m.Accel, m.BootSeconds, m.AgentStartSeconds, m.TotalSeconds, len(res.Export))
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

// writeCorpus writes the files of an oracle corpus case: the export reduced
// to the processes the steps started, as the agent wrote it, the sidecar with
// the state at the hook (when a step reported one), and the outcomes.
func writeCorpus(dir string, r *tetragonvm.Result) error {
	if r.Outcomes == nil {
		return errors.New("no outcomes to write")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(r.Outcomes, "", "  ")
	if err != nil {
		return err
	}
	steps := tetragonvm.FilterToSteps(r.Export, r.Outcomes)
	current, err := tetragonvm.CurrentLines(steps, r.Outcomes)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, guest.ExportFile), tetragonvm.JoinRaw(steps), 0o644); err != nil {
		return err
	}
	// The sidecar is only there when a step reported a state, and a rerecord
	// must not leave a stale one behind.
	if err := writeOptional(filepath.Join(dir, tetragonvm.CurrentFile), current); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, guest.OutcomesFile), append(b, '\n'), 0o644); err != nil {
		return err
	}
	if err := writeMeta(dir, r.Meta.Recording()); err != nil {
		return err
	}
	refusal := filepath.Join(dir, "refusal.txt")
	var line string
	for _, l := range strings.Split(r.AgentLog, "\n") {
		if strings.Contains(l, "level=error") {
			line = l
			break
		}
	}
	if line == "" || r.Outcomes.Error == "" {
		if err := os.Remove(refusal); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	return os.WriteFile(refusal, []byte(line+"\n"), 0o644)
}

// writeOptional writes data to path, or removes the file when data is empty.
func writeOptional(path string, data []byte) error {
	if len(data) == 0 {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	return os.WriteFile(path, data, 0o644)
}

func writeMeta(dir string, m tetragonvm.Meta) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "meta.json"), append(b, '\n'), 0o644)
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
	if err := writeMeta(dir, r.Meta); err != nil {
		return err
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			return err
		}
	}
	return nil
}
