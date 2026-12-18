// Package distrotest serves internal/harness/distro's repository fixtures to tests.
//
// [Fetcher] implements [distro.Fetcher] over testdata/repo: real repomd.xml
// files, trimmed primary.xml excerpts and a few real packages, each fetched
// once from the repository named in testdata/SOURCES.md. Tests in this module
// and in the tools module use it, so the resolver is exercised against the
// same facts everywhere without a network.
package distrotest
