package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/tehmaze/bpf/internal/harness/loadcheck"
	"github.com/tehmaze/bpf/internal/harness/rootdir"
	"github.com/tehmaze/bpf/internal/harness/vmrun"
)

func main() {
	results := flag.String("results", "build/loadcheck", "directory with the <series>.jsonl files of a sweep")
	out := flag.String("out", "ebpf/verifier/testdata/oracle", "directory to write verdicts.tsv, messages.tsv and helpers.tsv to")
	root := rootdir.Flag(flag.CommandLine)
	flag.Parse()
	if err := rootdir.Check(*root); err != nil {
		fmt.Fprintln(os.Stderr, "oraclegen:", err)
		os.Exit(2)
	}
	if err := run(rootdir.Join(*root, *results), rootdir.Join(*root, *out)); err != nil {
		fmt.Fprintln(os.Stderr, "oraclegen:", err)
		os.Exit(1)
	}
}

func run(results, out string) error {
	pinned, err := vmrun.Kernels()
	if err != nil {
		return err
	}
	var kernels []Kernel
	for _, k := range pinned {
		kernels = append(kernels, Kernel{Series: k.Version, Release: k.Tag})
	}
	files, err := filepath.Glob(filepath.Join(results, "*.jsonl"))
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return fmt.Errorf("no .jsonl files in %s", results)
	}
	records := map[string][]loadcheck.Record{}
	for _, name := range files {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		recs, err := Read(f)
		_ = f.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		for _, r := range recs {
			records[r.Kernel] = append(records[r.Kernel], r)
		}
	}
	tables, counts, err := Build(kernels, records)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, "verdicts.tsv"), tables.Verdicts, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, "messages.tsv"), tables.Messages, 0o644); err != nil {
		return err
	}
	// A sweep without the helper probes leaves helpers.tsv as it is.
	if h := Helpers(kernels, records); h != nil {
		if err := os.WriteFile(filepath.Join(out, "helpers.tsv"), h, 0o644); err != nil {
			return err
		}
	}
	var suites []string
	for s := range counts {
		suites = append(suites, s)
	}
	sort.Strings(suites)
	for _, s := range suites {
		for _, k := range kernels {
			if c := counts[s][k.Series]; c != nil {
				fmt.Printf("%-16s %-5s accepted %5d rejected %5d inconclusive %5d missing %5d\n",
					s, k.Series, c.Accepted, c.Rejected, c.Inconclusive, c.Missing)
			}
		}
	}
	return nil
}
