package since

// The Go tables (ztables.go, zsyscalls.go) are generated from testdata, which
// gen.sh derives from the Linux sources. go generate needs no network and
// reruns the second step only.
//
//go:generate go run ../mksince
