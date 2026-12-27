package libseccomp

// The Go table (ztables.go) is generated from testdata/names.txt, which
// testdata/gen.sh records from builds of libseccomp. go generate needs no
// network and reruns the second step only.
//
//go:generate go run mktable.go
