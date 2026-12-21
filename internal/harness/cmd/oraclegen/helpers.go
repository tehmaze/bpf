package main

import (
	"sort"
	"strings"

	"github.com/tehmaze/bpf/internal/harness/loadcheck"
)

// suiteHelperTarget is the suite of the helper probes of the program types
// that attach to a BTF target. Its features are "helper:<kind>:<helper>",
// where kind is fentry, fexit, tp_btf or lsm.
const suiteHelperTarget = "helper-target"

// Cells of helpers.tsv.
const (
	// Callable marks a helper that a program of the kind may call on the
	// release.
	Callable = "y"

	// NotCallable marks a helper the release refuses to programs of the
	// kind, or one that passes the call check and then fails to load in
	// every program, as bpf_get_func_ip does in tp_btf and lsm programs
	// (ENOTSUPP).
	NotCallable = "n"
)

// errnoNotSupp is the kernel's ENOTSUPP, which a load returns after the
// verifier for a helper that the program's attach point cannot serve.
const errnoNotSupp = 524

// Helpers makes helpers.tsv from the helper probes in the records: one row
// per attach kind and helper, one cell per pinned kernel, Callable,
// NotCallable or Missing where the kernel has no record. The rows are
// sorted by kind and helper.
func Helpers(kernels []Kernel, records map[string][]loadcheck.Record) []byte {
	col := map[string]int{}
	for i, k := range kernels {
		col[k.Series] = i
	}
	type key struct{ kind, helper string }
	rows := map[key][]string{}
	for series, recs := range records {
		i, ok := col[series]
		if !ok {
			continue
		}
		for _, r := range recs {
			if r.Suite != suiteHelperTarget {
				continue
			}
			parts := strings.SplitN(r.Feature, ":", 3)
			if len(parts) != 3 || parts[0] != "helper" {
				continue
			}
			k := key{parts[1], parts[2]}
			row := rows[k]
			if row == nil {
				row = make([]string, len(kernels))
				for j := range row {
					row[j] = Missing
				}
				rows[k] = row
			}
			cell := NotCallable
			if r.Verdict == loadcheck.VerdictPresent && r.Errno != errnoNotSupp {
				cell = Callable
			}
			row[i] = cell
		}
	}
	if len(rows) == 0 {
		return nil
	}
	keys := make([]key, 0, len(rows))
	for k := range rows {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].kind != keys[j].kind {
			return keys[i].kind < keys[j].kind
		}
		return keys[i].helper < keys[j].helper
	})
	var b strings.Builder
	b.WriteString("#kind\thelper")
	for _, k := range kernels {
		b.WriteString("\t" + k.Release)
	}
	b.WriteString("\n")
	for _, k := range keys {
		b.WriteString(k.kind + "\t" + k.helper + "\t" + strings.Join(rows[k], "\t") + "\n")
	}
	return []byte(b.String())
}
