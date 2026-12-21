// Package docexamples holds the Go programs that the documentation site shows.
//
// Each program is an Example function, so go test runs it and compares its
// output, and a page of the site under docs/pages/docs imports the file as
// text. The policies the programs read are the examples of the site, in
// docs/pages/examples, which cmd/bpf-seccomp's tests also check.
package docexamples
