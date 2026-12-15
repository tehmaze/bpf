//go:build fixtures

package policy

// Regenerate the fixtures of this package with
//
//	go generate -tags fixtures ./...
//
// run from the module root. The scripts need docker (errno table, libseccomp
// oracle, uapi constants and widths) or only the Go toolchain (source table,
// Docker default profile); see the comment at the top of each. units.sh, which downloads distribution
// packages, is not part of it: run it by hand to refresh
// testdata/baselines/units.raw.txt.
//go:generate sh internal/mkerrno/gen.sh
//go:generate sh ../testdata/uapi/gen.sh
//go:generate sh testdata/baselines/gen.sh
//go:generate go test -run TestOCIGolden -update .
//go:generate sh testdata/libseccomp/gen-oracle.sh
