//go:build fixtures

package seccomp

// Regenerate the libseccomp fixtures with
//
//	go generate -tags fixtures ./...
//
// run from the module root. testdata/libseccomp needs docker (libseccomp
// v2.5.5 built from source). The generator is separate from gen.go, which
// only runs offline.
//go:generate sh testdata/libseccomp/gen.sh
