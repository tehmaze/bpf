package tracingpolicy

import "errors"

// errNotImplemented marks an API whose implementation has not landed yet.
var errNotImplemented = errors.New("tracingpolicy: not implemented yet")

// ParseOptions control Parse.
type ParseOptions struct {
	// File names the input in diagnostics.
	File string

	// Release is the Tetragon release to check against; empty means
	// ReleaseLatest.
	Release Release

	// AllowUnsupported turns the CodeUnsupported errors (uprobes, LSM hooks,
	// USDT, filters not evaluated yet) into warnings. The unsupported parts
	// are dropped from the result, and selectors with an unsupported filter
	// keep it listed in Selector.Unsupported.
	AllowUnsupported bool
}

// Parse reads one or more YAML documents, each a TracingPolicy or
// TracingPolicyNamespaced. On failure the error is a Diagnostics.
func Parse(data []byte, opts ParseOptions) ([]*Policy, error) {
	return nil, errNotImplemented
}

// ParseFile reads the file at path with Parse; opts.File defaults to path.
func ParseFile(path string, opts ParseOptions) ([]*Policy, error) {
	return nil, errNotImplemented
}
