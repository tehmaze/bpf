// Command oraclegen rebuilds the verifier verdict table in
// ebpf/verifier/testdata/oracle from the results of a loadcheck sweep. -root
// is the checkout of the root module; -results and -out are relative to it:
//
//	go run -C internal/harness ./cmd/oraclegen -root ../.. -results build/loadcheck
//
// The results directory holds one <series>.jsonl per kernel, as written by
// "bpf-loadcheck run -all": one JSON record per program and kernel. Only the
// program suites, selftests and verifier-clang, go into these tables. The
// helper probes of fentry, fexit, tp_btf and lsm programs go into
// helpers.tsv instead: one row per attach kind and helper, "y" where the
// kernel lets a program of that kind call it and "n" where it does not. The
// command writes verdicts.tsv, one line per case with one cell per pinned
// kernel (in the order of internal/harness/vmrun/kernels.txt), and messages.tsv, the
// first verifier message of every rejection, and prints the counts per suite
// and kernel.
package main
