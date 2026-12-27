package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/object"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/internal/harness/kernelbtf"
)

// A replayRow is a program with the recorded census result and what the
// kernel did.
type replayRow struct {
	program string

	// ours is empty for a program that the census did not judge.
	ours, kernelResult string
}

// A replayVerdict is the answer of the command on a program.
type replayVerdict struct {
	Verdict, Reason string
	Rewrites        []struct{ From, To string }
}

// A replayJob is an object to run bpf-verify on for one kernel.
type replayJob struct {
	kernel, file string
	args         []string
	rows         []replayRow

	// asIs says that the kernel was given the programs without what a loader
	// changes for it.
	asIs bool

	// setup says what the census sets up for a program that the command
	// cannot, or "".
	setup func(program string) string
}

// replayVerdicts are the verdicts of the command, by census result.
var replayVerdicts = map[string]string{resVerified: "accepted", resRefused: "refused", resUnverified: "unverified"}

// TestVerifyCommandReplay runs the command bpf-verify of the checkout on the
// Cilium and Tetragon objects, with the BTF of the kernels, and compares its
// verdicts with those recorded in testdata. It does the same for the objects
// of ebpf/testdata and, when BPF_SELFTESTS_DIR names them, the kernel's
// selftests, which have the verdict of the kernel only. Where the census sets up a program in a way that the command
// has no flag for, it only checks that the command does not accept what the
// kernel refused, and logs the programs by reason. For a program that the
// census refuses without the verifier, the kernel's own verdict counts.
//
// The test takes minutes and needs the objects and the cached BTF of the
// kernels. It runs when BPF_VERIFY_REPLAY is 1, and then fails when something
// is missing.
func TestVerifyCommandReplay(t *testing.T) {
	if os.Getenv("BPF_VERIFY_REPLAY") != "1" {
		t.Skip("BPF_VERIFY_REPLAY is not 1")
	}
	tmp := t.TempDir()
	command := filepath.Join(tmp, "bpf-verify")
	build := exec.Command("go", "build", "-o", command, "./cmd/bpf-verify")
	build.Dir = filepath.Join("..", "..", "..", "..")
	build.Env = append(os.Environ(), "GOWORK=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	specs := map[string]*btf.Spec{}
	btfFile := func(k string) string {
		path := filepath.Join(tmp, k+".btf")
		if specs[k] == nil {
			spec, err := kernelbtf.Cached(k)
			if err != nil {
				t.Fatalf("BTF of Linux %s: %v", k, err)
			}
			specs[k] = spec
			if err := os.WriteFile(path, spec.Raw(), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return path
	}

	t.Run("cilium", func(t *testing.T) {
		header, vs := readVerdicts(t)
		dir := defaultCiliumDir()
		line, err := objectsLine(dir)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(header, line) {
			t.Fatalf("the objects in %s are not those of %s", dir, verdictsFile)
		}
		jobs := map[string]*replayJob{}
		for _, v := range vs {
			key := v.kernel + " " + v.object
			if jobs[key] == nil {
				name, _, _ := strings.Cut(v.object, "#")
				l, ok := ciliumProgram(name)
				if !ok {
					t.Fatalf("no loads for %s", name)
				}
				j := &replayJob{kernel: v.kernel, file: filepath.Join(dir, name), args: []string{"-btf", btfFile(v.kernel)}}
				for _, s := range l.loads()[0] {
					j.args = append(j.args, "-set", fmt.Sprintf("__config_%s=%v", s.name, s.value))
				}
				jobs[key] = j
			}
			jobs[key].rows = append(jobs[key].rows, replayRow{v.program, v.ours, v.kernelResult})
		}
		replay(t, command, jobs)
	})

	t.Run("tetragon", func(t *testing.T) {
		_, vs := readTetragonVerdicts(t)
		dir := defaultTetragonDir()
		jobs := map[string]*replayJob{}
		for _, v := range vs {
			key := v.kernel + " " + v.object
			if jobs[key] == nil {
				file := filepath.Join(dir, v.object)
				args := []string{"-btf", btfFile(v.kernel)}
				attach, setup := tetragonSetup(t, file, specs[v.kernel])
				jobs[key] = &replayJob{kernel: v.kernel, file: file, args: append(args, attach...), setup: setup}
			}
			jobs[key].rows = append(jobs[key].rows, replayRow{v.program, v.ours, v.kernelResult})
		}
		replay(t, command, jobs)
	})

	// The tables of the command's own tests, here with the BTF of the kernels.
	root := filepath.Join("..", "..", "..", "..")
	withBTF := func(k string) []string {
		if k == "4.19" { // built without BTF
			return nil
		}
		return []string{"-btf", btfFile(k)}
	}
	t.Run("objects", func(t *testing.T) {
		table := filepath.Join(root, "cmd", "bpf-verify", "testdata", "verdicts.tsv")
		replay(t, command, tableJobs(t, table, "", "objects", filepath.Join(root, "ebpf", "testdata"), withBTF))
	})
	t.Run("selftests", func(t *testing.T) {
		dir := os.Getenv("BPF_SELFTESTS_DIR")
		if dir == "" {
			t.Skip("BPF_SELFTESTS_DIR is not set")
		}
		oracle := filepath.Join(root, "ebpf", "verifier", "testdata", "oracle")
		jobs := tableJobs(t, filepath.Join(oracle, "verdicts.tsv"), filepath.Join(oracle, "known_gaps.tsv"), "selftests", dir, withBTF)
		for _, j := range jobs {
			// The kernels were given this one with BPF_F_STRICT_ALIGNMENT.
			j.rows = slices.DeleteFunc(j.rows, func(r replayRow) bool {
				return r.program == "packet_access_test17_pruning_alignment"
			})
		}
		replay(t, command, jobs)
	})

	// The BTF of another release draws a warning, except between releases
	// that enumerate the same helpers and types.
	t.Run("foreign BTF", func(t *testing.T) {
		alike := [][2]string{{"7.0", "7.1"}, {"7.2", "7.3"}, {"7.2", "7.4"}, {"7.3", "7.4"}}
		file := filepath.Join("..", "..", "..", "..", "ebpf", "testdata", "object", "lines.bpfel.o")
		series := kernelbtf.Versions()
		for _, from := range series[1:] {
			for _, k := range series {
				out, err := exec.Command(command, "-kernel", k, "-btf", btfFile(from), file).CombinedOutput()
				if err != nil {
					t.Fatalf("BTF of %s for %s: %v\n%s", from, k, err, out)
				}
				want := k != from && !slices.Contains(alike, [2]string{from, k}) && !slices.Contains(alike, [2]string{k, from})
				if got := strings.Contains(string(out), "warning: "); got != want {
					t.Errorf("BTF of %s for %s: warning %v, want %v\n%s", from, k, got, want, out)
				}
			}
		}
	})
}

// tableJobs returns the jobs for the rows of a suite in a table of kernel
// verdicts, with the objects in dir. It leaves out the cells that the table
// gaps, if any, says the verifier package gets wrong.
func tableJobs(t *testing.T, table, gaps, suite, dir string, args func(kernel string) []string) map[string]*replayJob {
	t.Helper()
	read := func(path string) (kernels []string, rows map[string][]string) {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		rows = map[string][]string{}
		for line := range strings.Lines(string(data)) {
			f := strings.Split(strings.TrimSuffix(line, "\n"), "\t")
			switch f[0] {
			case "#suite":
				for _, k := range f[2:] {
					v, err := parseSeries(strings.Join(strings.SplitN(k, ".", 3)[:2], "."))
					if err != nil {
						t.Fatal(err)
					}
					kernels = append(kernels, v.String())
				}
			case suite:
				rows[f[1]] = f[2:]
			}
		}
		return kernels, rows
	}
	kernels, rows := read(table)
	wrong := map[string][]string{}
	if gaps != "" {
		_, wrong = read(gaps)
	}
	jobs := map[string]*replayJob{}
	for name, cells := range rows {
		file, program, _ := strings.Cut(name, ":")
		if len(cells) != len(kernels) {
			t.Fatalf("%s: %s has %d cells, want %d", table, name, len(cells), len(kernels))
		}
		for i, k := range kernels {
			cell, _, _ := strings.Cut(cells[i], ":") // R:reason
			result := map[string]string{"A": "loaded", "R": "refused"}[cell]
			if g := wrong[name]; result == "" || g != nil && (g[i] == "U" || g[i] == "x") {
				continue
			}
			key := k + " " + file
			if jobs[key] == nil {
				jobs[key] = &replayJob{kernel: k, file: filepath.Join(dir, file), args: args(k), asIs: true}
			}
			jobs[key].rows = append(jobs[key].rows, replayRow{program: program, kernelResult: result})
		}
	}
	return jobs
}

// tetragonSetup returns the -attach flags for the programs of a Tetragon
// object whose section has a placeholder, with the hooks that judge puts in
// their place, and what else judge does that the command cannot be told.
func tetragonSetup(t *testing.T, file string, spec *btf.Spec) (args []string, setup func(string) string) {
	t.Helper()
	c, err := object.LoadFile(file, object.WithTargetBTF(spec))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range c.Programs {
		hook, ok := standInHook(p.Name, p.Type)
		if !ok {
			continue
		}
		fn := p.AttachTo
		switch {
		case p.Type == progs.TypeLSM:
			fn = "bpf_lsm_" + fn
		case p.AttachType == progs.AttachTraceIter:
			fn = "bpf_iter_" + fn
		}
		if p.AttachTo == "" || spec.Func(fn) == nil {
			args = append(args, "-attach", p.Name+"="+hook)
		}
	}
	return args, func(program string) string {
		p := c.Program(program)
		if p == nil {
			t.Errorf("%s has no program %s", file, program)
			return ""
		}
		if errors.Is(p.Err, object.ErrUnresolvedFunc) {
			return "the census links in the functions cel_expr_N"
		}
		return ""
	}
}

// replay runs the command for every job and compares the verdicts.
func replay(t *testing.T, command string, jobs map[string]*replayJob) {
	var (
		mu    sync.Mutex
		wg    sync.WaitGroup
		equal = map[string]int{}

		// rewritten counts programs that the command changed as a loader does.
		rewritten int

		setups = map[string][]string{}
		slots  = make(chan struct{}, max(1, runtime.GOMAXPROCS(0)/2))
	)
	for _, key := range slices.Sorted(maps.Keys(jobs)) {
		j := jobs[key]
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			verdicts, err := runVerify(command, j)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				t.Errorf("%s: %v", key, err)
				return
			}
			for _, r := range j.rows {
				got, ok := verdicts[r.program]
				if !ok {
					t.Errorf("%s: no verdict on %s", key, r.program)
					continue
				}
				if len(got.Rewrites) > 0 {
					if j.asIs {
						continue
					}
					rewritten++
				}
				why := ""
				if j.setup != nil {
					why = j.setup(r.program)
				}
				// The kernel got a program that was set up in the same way, so
				// it may have loaded what the command refuses.
				if got.Verdict == "accepted" && r.kernelResult == "refused" || got.Verdict == "refused" && r.kernelResult == "loaded" && why == "" {
					t.Errorf("%s %s: %s (%s), the kernel %s it", key, r.program, got.Verdict, got.Reason, r.kernelResult)
				}
				if why == "" && r.ours == resRefusedNew {
					why = "the census refuses it in ebpf.New, by the features of the kernel"
				}
				if why != "" {
					setups[why] = append(setups[why], fmt.Sprintf("%s %s: %s (%s); the kernel %s it, the census: %s", key, r.program, got.Verdict, got.Reason, r.kernelResult, r.ours))
					continue
				}
				if r.ours == "" { // the table has the kernel's verdict only
					equal[got.Verdict]++
					continue
				}
				if want := replayVerdicts[r.ours]; got.Verdict != want {
					t.Errorf("%s %s: %s (%s), the census %s", key, r.program, got.Verdict, got.Reason, r.ours)
					continue
				}
				equal[got.Verdict]++
			}
		})
	}
	wg.Wait()
	t.Logf("equal: %v; with a helper rewritten: %d", equal, rewritten)
	for _, why := range slices.Sorted(maps.Keys(setups)) {
		t.Logf("%d not compared, %s:\n%s", len(setups[why]), why, strings.Join(setups[why], "\n"))
	}
	if equal["accepted"] == 0 || equal["refused"] == 0 {
		t.Errorf("no accepted or no refused program among %v", equal)
	}
}

// runVerify returns the verdict and the reason of every program of j.
func runVerify(command string, j *replayJob) (map[string]replayVerdict, error) {
	args := append([]string{"-format", "json", "-kernel", j.kernel}, j.args...)
	cmd := exec.Command(command, append(args, j.file)...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	var ee *exec.ExitError
	if err != nil && (!errors.As(err, &ee) || ee.ExitCode() == 2) {
		return nil, fmt.Errorf("%v: %w: %s", cmd.Args, err, stderr.String())
	}
	if stderr.Len() > 0 {
		return nil, fmt.Errorf("unexpected output on stderr: %s", stderr.String())
	}
	var report struct {
		Programs []struct {
			Name    string
			Results []replayVerdict
		}
	}
	if err := json.Unmarshal(out, &report); err != nil {
		return nil, err
	}
	verdicts := map[string]replayVerdict{}
	for _, p := range report.Programs {
		verdicts[p.Name] = p.Results[0]
	}
	return verdicts, nil
}
