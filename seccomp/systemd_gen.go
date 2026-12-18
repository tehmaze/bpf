//go:build fixtures

package seccomp

// Regenerate zsystemd.go, the systemd group tables, and zsystemd_builds.go,
// the tables of the distribution builds, with
//
//	go generate -tags fixtures ./...
//
// run from the module root. The generator fetches the pinned systemd sources
// once into a cache directory and checks their hashes. The builds come from the
// systemd-analyze listings committed in testdata/systemd and need no network.
// It is separate from
// gen.go, which only runs offline. The oracle goldens in testdata/systemd come
// from testdata/systemd/oracle/gen.sh instead, which needs docker.
//go:generate go run ./internal/mksystemd
//go:generate go run ./internal/mksystemd -builds -o zsystemd_builds.go
