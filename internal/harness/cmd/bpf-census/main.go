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
	source := flag.String("source", "all", "the objects to judge: cilium, tetragon or all")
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
		err = census(*source, *out, *ciliumDir, *ciliumConfig, *tetragonDir, *jobs, *limit)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "bpf-census:", err)
		os.Exit(1)
	}
}

// census judges every object of source on its kernels, in worker processes,
// and writes the sorted table to out.
func census(source, out, ciliumDir, ciliumConfig, tetragonDir string, n int, limit time.Duration) error {
	kernels := kernelbtf.Versions()
	var all []job
	if source == "cilium" || source == "all" {
		js, err := ciliumJobs(ciliumDir, kernels, ciliumConfig)
		if err != nil {
			return err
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
	if len(all) == 0 {
		return fmt.Errorf("-source %q: want cilium, tetragon or all", source)
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	var (
		mu   sync.Mutex
		rows []string
		wg   sync.WaitGroup
		work = make(chan job)
	)
	for range max(n, 1) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range work {
				got := runJob(self, j, limit)
				mu.Lock()
				rows = append(rows, got...)
				mu.Unlock()
			}
		}()
	}
	start := time.Now()
	for i, j := range all {
		work <- j
		if (i+1)%50 == 0 {
			fmt.Fprintf(os.Stderr, "bpf-census: %d of %d jobs started after %v\n", i+1, len(all), time.Since(start).Round(time.Second))
		}
	}
	close(work)
	wg.Wait()
	slices.Sort(rows)
	return os.WriteFile(out, []byte(header+"\n"+strings.Join(rows, "\n")+"\n"), 0o644)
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
