package tracingpolicy

// FixtureAPIVersion and FixtureKind identify an event fixture file.
const (
	// FixtureAPIVersion is the apiVersion of an event fixture document.
	FixtureAPIVersion = "tracing.maze.io/v1alpha1"

	// FixtureKind is the kind of an event fixture document.
	FixtureKind = "TracingEvents"
)

// ReadFixtures reads a YAML event fixture file: hand-written events, each
// with an optional expectation (Event.Observed). file names the input in
// positions and diagnostics. On failure the error is a Diagnostics.
func ReadFixtures(data []byte, file string) (*EventSet, error) {
	return nil, errNotImplemented
}
