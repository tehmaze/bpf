package tracingpolicy

// Release is a Tetragon release, such as "v1.8.0".
type Release string

// The supported Tetragon releases. A policy is checked against the fields
// and values of one of them.
const (
	// ReleaseLatest is the newest supported release.
	ReleaseLatest Release = "v1.8.0"

	// ReleasePrevious is the release before it.
	ReleasePrevious Release = "v1.7.1"
)

// Releases lists the supported releases, newest first.
var Releases = []Release{ReleaseLatest, ReleasePrevious}

// Supported reports whether r is one of [Releases].
func (r Release) Supported() bool {
	for _, s := range Releases {
		if r == s {
			return true
		}
	}

	return false
}
