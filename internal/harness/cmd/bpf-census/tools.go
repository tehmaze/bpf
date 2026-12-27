package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/tehmaze/bpf/ebpf/object"
	"github.com/tehmaze/bpf/internal/harness/kernelbtf"
)

const (
	// toolsSource prefixes the source of the rows of a tool's objects.
	toolsSource = "tools/"

	// toolsKernels is the default of -kernels.
	toolsKernels = "5.10,5.15,6.1,6.6,6.12,6.18,7.4"

	toolsNotes = "loader not reproduced: load-time constants, map sizes and attach targets are those of the object"

	// wholeObject bounds the time of one run over a whole object, in program
	// time limits. A run that takes longer is split into one per program.
	wholeObject = 10
)

// toolsJobs pairs each object of the MANIFEST.tsv that toolsobj/build.sh
// writes in dir with each of the kernels, a list separated by commas. The
// kernel BTF of each must be cached: without it nearly every program is
// unverified.
func toolsJobs(dir, kernels string) ([]job, error) {
	series := strings.Split(kernels, ",")
	for _, k := range series {
		if _, err := kernelbtf.Path(k); err != nil {
			return nil, err
		}
	}

	b, err := os.ReadFile(filepath.Join(dir, "MANIFEST.tsv"))
	if err != nil {
		return nil, fmt.Errorf("-tools: %w", err)
	}

	var jobs []job

	for line := range strings.Lines(string(b)) {
		fs := strings.Split(strings.TrimSuffix(line, "\n"), "\t")
		if len(fs) != 5 {
			return nil, fmt.Errorf("-tools: MANIFEST.tsv: %q has %d columns, want 5", line, len(fs))
		}

		for _, k := range series {
			jobs = append(jobs, job{
				source: toolsSource + fs[0], object: filepath.Join(dir, fs[0], fs[3]),
				kernel: k, notes: toolsNotes, load: -1,
			})
		}
	}

	if len(jobs) == 0 {
		return nil, fmt.Errorf("-tools: no objects in %s", dir)
	}

	return jobs, nil
}

// buildVerify builds cmd/bpf-verify of the root module into dir.
func buildVerify(dir string) (string, error) {
	bin := filepath.Join(dir, "bpf-verify")

	cmd := exec.Command("go", "build", "-o", bin, "github.com/tehmaze/bpf/cmd/bpf-verify")
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("build bpf-verify: %w: %s", err, out)
	}

	return bin, nil
}

// A verifyRun is the outcome of one run of bpf-verify: its JSON, or why there
// is none.
type verifyRun struct {
	json []byte

	// timeout is set when the run was stopped, and crash when it panicked.
	// Otherwise a run without JSON could not read the object.
	timeout, crash bool

	message string
}

// verifyObject runs bpf-verify on the object of j, for one program or, when prog
// is empty, for all of them.
func verifyObject(bin string, j job, prog string, limit time.Duration) verifyRun {
	btfFile, err := kernelbtf.Path(j.kernel)
	if err != nil {
		return verifyRun{message: err.Error()}
	}

	args := []string{"-format", "json", "-kernel", j.kernel, "-btf", j.kernel + "=" + btfFile}
	if prog != "" {
		args = append(args, "-prog", prog)
	}

	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()

	cmd := exec.CommandContext(ctx, bin, append(args, j.object)...)
	cmd.Env = append(os.Environ(), "GOMAXPROCS=2")

	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()

	if ctx.Err() != nil {
		return verifyRun{timeout: true, message: fmt.Sprintf("no verdict in %v", limit)}
	}

	// Exit status 1 is a refusal and 3 an unverified program. A panic exits
	// with 2, as a usage error does.
	var ee *exec.ExitError
	if err == nil || errors.As(err, &ee) && (ee.ExitCode() == 1 || ee.ExitCode() == 3) {
		return verifyRun{json: stdout.Bytes()}
	}

	s := stderr.String()
	if i := strings.Index(s, "panic:"); i >= 0 || strings.Contains(s, "fatal error:") || ee == nil || ee.ExitCode() != 2 {
		s = s[max(i, 0):]

		return verifyRun{crash: true, message: fmt.Sprintf("bpf-verify crashed: %v: %s", err, s[:min(len(s), 1000)])}
	}

	return verifyRun{message: lastBytes(s, 500)}
}

// runTool judges the object of j with bpf-verify and returns its rows. When a
// run over the whole object times out or crashes, each program is run by
// itself, so that only the one at fault goes without a verdict.
func runTool(bin string, j job, limit time.Duration) []string {
	var programs []*object.Program
	if c, err := object.LoadFile(j.object, object.WithSectionPrefixes()); err == nil {
		programs = c.Programs
	}

	noAutoload := map[string]bool{}
	for _, p := range programs {
		noAutoload[p.Name] = p.NoAutoload
	}

	rows := func(r verifyRun, prog, typ string) []string {
		if r.json != nil {
			got, err := toolRows(j, r.json, noAutoload)
			if err == nil {
				return got
			}

			r.message = err.Error()
		}

		result := resNotBuilt
		if r.timeout {
			result = resTimeout
		}

		return []string{tableRow(j, prog, typ, result, r.message, j.notes)}
	}

	whole := verifyObject(bin, j, "", limit*time.Duration(max(1, min(len(programs), wholeObject))))

	switch {
	case !whole.timeout && !whole.crash:
		return rows(whole, "*", "")
	case len(programs) == 0:
		return rows(whole, "*", "")
	case len(programs) == 1:
		return rows(whole, programs[0].Name, programs[0].Type.String())
	}

	var all []string
	for _, p := range programs {
		all = append(all, rows(verifyObject(bin, j, p.Name, limit), p.Name, p.Type.String())...)
	}

	return all
}

// tableRow is one line of the census table, for a source that has no
// cilium_loader column.
func tableRow(j job, prog, typ, result, message, notes string) string {
	clean := strings.NewReplacer("\t", " ", "\n", " | ").Replace

	return strings.Join([]string{j.source, j.name(), prog, typ, j.kernel, result, clean(message), clean(notes), ""}, "\t")
}

// verifyReport is what the census reads of the JSON output of bpf-verify.
type verifyReport struct {
	Programs []struct {
		Name    string `json:"name"`
		Type    string `json:"type"`
		Results []struct {
			Verdict string   `json:"verdict"`
			Reason  string   `json:"reason"`
			Insn    *int     `json:"insn"`
			Missing []string `json:"missing"`

			Line *struct {
				File string `json:"file"`
				Line int    `json:"line"`
			} `json:"line"`

			Rewrites []struct {
				From string `json:"from"`
				To   string `json:"to"`
			} `json:"rewrites"`
		} `json:"results"`
	} `json:"programs"`
}

// verdictResults maps the verdicts of bpf-verify to the results of the table.
var verdictResults = map[string]string{"accepted": resVerified, "refused": resRefused, "unverified": resUnverified}

// toolRows turns the JSON of a run of bpf-verify on one kernel into rows.
func toolRows(j job, data []byte, noAutoload map[string]bool) ([]string, error) {
	var report verifyReport
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("JSON of bpf-verify: %w", err)
	}

	var rows []string

	for _, p := range report.Programs {
		for _, r := range p.Results {
			result, ok := verdictResults[r.Verdict]
			if !ok {
				return nil, fmt.Errorf("JSON of bpf-verify: unknown verdict %q", r.Verdict)
			}

			message, notes := r.Reason, j.notes
			if len(r.Missing) > 0 {
				message += " [missing: " + strings.Join(r.Missing, ", ") + "]"
			}

			if r.Insn != nil {
				notes += fmt.Sprintf("; at insn %d", *r.Insn)
			}

			if r.Line != nil {
				notes += fmt.Sprintf("; %s:%d", r.Line.File, r.Line.Line)
			}

			for _, w := range r.Rewrites {
				notes += fmt.Sprintf("; %s turned into %s", w.From, w.To)
			}

			if noAutoload[p.Name] {
				notes += "; '?' section: the loader skips it unless asked"
			}

			rows = append(rows, tableRow(j, p.Name, p.Type, result, message, notes))
		}
	}

	return rows, nil
}
