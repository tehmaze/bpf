// Command oraclegen rebuilds the verifier verdict table in
// ebpf/verifier/testdata/oracle from the results of a loadcheck sweep:
//
//	go run ./ebpf/verifier/internal/oraclegen -results build/loadcheck
//
// The results directory holds one <series>.jsonl per kernel, as written by
// "bpf-loadcheck run -all": one JSON record per program and kernel. The
// command writes verdicts.tsv, one line per case with one cell per pinned
// kernel (in the order of internal/vmrun/kernels.txt), and messages.tsv, the
// first verifier message of every rejection, and prints the counts per suite
// and kernel.
package main
