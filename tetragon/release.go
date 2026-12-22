package tetragon

// Release is a Tetragon release, such as "v1.8.0".
type Release string

// The supported Tetragon releases. A policy is checked against the fields
// and values of one of them.
//
// v1.7.0 differs from v1.7.1 in three places this package models:
//
//   - btfTypeModule, an argument field, is new in v1.7.1. A v1.7.0 policy
//     that sets it is rejected.
//   - returnArgAction: Post was removed in v1.7.1. v1.7.0 still takes it, so
//     it is accepted there with a warning and rejected from v1.7.1 on.
//   - A TracingPolicyNamespaced with uprobes or usdts loads on v1.7.0 but is
//     rejected from v1.7.1 on, so it is accepted there with a warning.
const (
	// ReleaseLatest is the newest supported release.
	ReleaseLatest Release = "v1.8.0"

	// ReleasePrevious is the release before it.
	ReleasePrevious Release = "v1.7.1"

	// ReleaseV170 is the release before ReleasePrevious.
	ReleaseV170 Release = "v1.7.0"
)

// Releases lists the supported releases, newest first.
var Releases = []Release{ReleaseLatest, ReleasePrevious, ReleaseV170}

// Supported reports whether r is one of [Releases].
func (r Release) Supported() bool {
	for _, s := range Releases {
		if r == s {
			return true
		}
	}

	return false
}
