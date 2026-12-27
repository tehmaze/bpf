package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tehmaze/bpf/internal/harness/kernelbtf"
)

// header names the columns of the census table.
const header = "source\tobject\tprogram\ttype\tkernel\tresult\tmessage\tnotes\tcilium_loader"

func main() {
	source := flag.String("source", "all", "the objects to judge: cilium, tetragon, tools or all (cilium and tetragon)")
	toolsDir := flag.String("tools", "", "directory that toolsobj/build.sh wrote, for -source tools")
	kernels := flag.String("kernels", toolsKernels, "kernel series that -source tools judges for, separated by commas")
	verify := flag.String("bpf-verify", "", "bpf-verify binary of -source tools; built from cmd/bpf-verify by default")
	out := flag.String("out", "", "file to write the table to (required unless -summary)")
	jobs := flag.Int("j", 4, "objects judged at the same time")
	limit := flag.Duration("timeout", time.Minute, "time limit per program")
	ciliumDir := flag.String("cilium", defaultCiliumDir(), "directory of the Cilium CI objects")
	tetragonDir := flag.String("tetragon", defaultTetragonDir(), "directory of the Tetragon objects")
	summary := flag.String("summary", "", "print the summary of a table written before, and nothing else")
	worker := flag.Bool("worker", false, "internal: judge one object on one kernel and write its rows to stdout")
	obj := flag.String("object", "", "internal: the object of -worker")
	kv := flag.String("kernel", "", "internal: the kernel series of -worker")
	src := flag.String("worker-source", "", "internal: the source of -worker")
	notes := flag.String("notes", "", "internal: the notes of -worker")
	from := flag.Int("from", 0, "internal: the first program of -worker")
	load := flag.Int("load", -1, "internal: the Cilium CI load of -worker, or -1")
	ciliumLoad := flag.Int("cilium-load", -1, "with -cilium-config ci, judge only this load of each object (0 is the first); -1 judges them all")
	ciliumConfig := flag.String("cilium-config", "defaults", "load-time constants of the Cilium objects: defaults (those in the objects) or ci (each load of Cilium's verifier complexity test)")
	flag.Parse()

	var err error
	switch {
	case *worker:
		err = judge(os.Stdout, job{source: *src, object: *obj, kernel: *kv, notes: *notes, load: *load}, *from, *limit)
		var te errTimeout
		if errors.As(err, &te) {
			fmt.Fprintf(os.Stderr, "NEXT %d\n", te.next)
			os.Exit(3)
		}
	case *summary != "":
		err = summarize(os.Stdout, *summary)
	case *out == "":
		err = errors.New("-out is required")
	default:
		tools := toolsFlags{dir: *toolsDir, kernels: *kernels, verify: *verify}
		err = census(*source, *out, *ciliumDir, *ciliumConfig, *ciliumLoad, *tetragonDir, tools, *jobs, *limit)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "bpf-census:", err)
		os.Exit(1)
	}
}

// toolsFlags are the flags of -source tools.
type toolsFlags struct {
	dir, kernels, verify string
}

// census judges every object of source on its kernels, in worker processes,
// and writes the sorted table to out. Rows go to out.partial as each job
// ends; a census started again with the same flags skips the jobs found
// there, and the partial file goes once the table is written.
func census(source, out, ciliumDir, ciliumConfig string, ciliumLoad int, tetragonDir string, tools toolsFlags, n int, limit time.Duration) error {
	kernels := kernelbtf.Versions()
	var all []job
	if source == "cilium" || source == "all" {
		js, err := ciliumJobs(ciliumDir, kernels, ciliumConfig)
		if err != nil {
			return err
		}
		if ciliumLoad >= 0 {
			js = slices.DeleteFunc(js, func(j job) bool { return j.load != ciliumLoad })
		}
		all = append(all, js...)
	}
	if source == "tetragon" || source == "all" {
		js, err := tetragonJobs(tetragonDir, kernels)
		if err != nil {
			return err
		}
		all = append(all, js...)
	}
	if source == "tools" {
		js, err := toolsJobs(tools.dir, tools.kernels)
		if err != nil {
			return err
		}
		all = append(all, js...)
		if tools.verify == "" {
			tmp, err := os.MkdirTemp("", "bpf-census")
			if err != nil {
				return err
			}
			defer func() { _ = os.RemoveAll(tmp) }()
			if tools.verify, err = buildVerify(tmp); err != nil {
				return err
			}
		}
	}
	if len(all) == 0 {
		return fmt.Errorf("-source %q: want cilium, tetragon, tools or all", source)
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	partial := out + ".partial"
	done, err := finished(partial)
	if err != nil {
		return err
	}
	todo := all[:0:0]
	for _, j := range all {
		if !done[j.source+"\t"+j.name()+"\t"+j.kernel] {
			todo = append(todo, j)
		}
	}
	if len(todo) < len(all) {
		fmt.Fprintf(os.Stderr, "bpf-census: %d of %d jobs already in %s\n", len(all)-len(todo), len(all), partial)
	}
	f, err := os.OpenFile(partial, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	var (
		mu   sync.Mutex
		wg   sync.WaitGroup
		werr error
		work = make(chan job)
	)
	for range max(n, 1) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range work {
				var got []string
				if strings.HasPrefix(j.source, toolsSource) {
					got = runTool(tools.verify, j, limit)
				} else {
					got = runJob(self, j, limit)
				}
				if len(got) == 0 {
					continue
				}
				mu.Lock()
				// One write per job: a run stopped half way leaves at most
				// one cut line, which finished drops.
				if _, err := f.WriteString(strings.Join(got, "\n") + "\n"); err != nil && werr == nil {
					werr = err
				}
				mu.Unlock()
			}
		}()
	}
	start := time.Now()
	for i, j := range todo {
		work <- j
		if (i+1)%50 == 0 {
			fmt.Fprintf(os.Stderr, "bpf-census: %d of %d jobs started after %v\n", i+1, len(todo), time.Since(start).Round(time.Second))
		}
	}
	close(work)
	wg.Wait()
	if err := errors.Join(werr, f.Close()); err != nil {
		return err
	}
	rows, err := tableRows(partial)
	if err != nil {
		return err
	}
	slices.Sort(rows)
	if err := os.WriteFile(out, []byte(header+"\n"+strings.Join(rows, "\n")+"\n"), 0o644); err != nil {
		return err
	}
	return os.Remove(partial)
}

// tableRows returns the whole rows of a partial table: a last line that a
// stopped run cut short, without its newline, is left out.
func tableRows(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s := string(b)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	} else {
		s = ""
	}
	if s == "" {
		return nil, nil
	}
	return strings.Split(s, "\n"), nil
}

// finished reads a partial table that an earlier run of the same census
// left and returns the jobs it holds, as source, job name and kernel joined
// by tabs. It cuts the file after its last whole line, so that the rows a
// resumed run appends start on a line of their own.
func finished(path string) (map[string]bool, error) {
	rows, err := tableRows(path)
	if err != nil {
		return nil, err
	}
	done := map[string]bool{}
	size := 0
	for _, r := range rows {
		size += len(r) + 1
		if fs := strings.SplitN(r, "\t", 6); len(fs) == 6 {
			done[fs[0]+"\t"+fs[1]+"\t"+fs[4]] = true
		}
	}
	if _, err := os.Stat(path); err == nil {
		if err := os.Truncate(path, int64(size)); err != nil {
			return nil, err
		}
	}
	return done, nil
}

var reNext = regexp.MustCompile(`NEXT (\d+)`)

// runJob judges j in worker processes, a new one after each timeout, and
// returns its rows. A worker that fails otherwise leaves a row that says so.
func runJob(self string, j job, limit time.Duration) []string {
	var rows []string
	from := 0
	for {
		cmd := exec.Command(self, "-worker", "-object", j.object, "-kernel", j.kernel, "-worker-source", j.source,
			"-notes", j.notes, "-from", strconv.Itoa(from), "-timeout", limit.String(), "-load", strconv.Itoa(j.load))
		cmd.Env = append(os.Environ(), "GOMAXPROCS=2")
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		sc := bufio.NewScanner(&stdout)
		sc.Buffer(nil, 1<<24)
		for sc.Scan() {
			rows = append(rows, sc.Text())
		}
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == 3 {
			if m := reNext.FindStringSubmatch(stderr.String()); m != nil {
				from, _ = strconv.Atoi(m[1])
				continue
			}
		}
		if err != nil {
			msg := strings.NewReplacer("\t", " ", "\n", " | ").Replace(fmt.Sprintf("worker: %v: %s", err, lastBytes(stderr.String(), 500)))
			rows = append(rows, strings.Join([]string{j.source, j.name(), "*", "", j.kernel, resNotBuilt, msg, j.notes, ""}, "\t"))
		}
		return rows
	}
}

func lastBytes(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}
