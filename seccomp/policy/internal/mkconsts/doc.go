// Command mkconsts writes zconsts.go and zwidths.go of package policy from
// seccomp/testdata/uapi/consts.tsv and widths.tsv. It is run by
// testdata/uapi/gen.sh and needs no network.
//
// Usage:
//
//	mkconsts UAPIDIR OUTDIR
package main
