// Package schematest checks the JSON Schemas of Tetragon TracingPolicy files,
// schema/tracingpolicy.*.json, with a third-party validator.
//
// It is a module of its own so that the library does not depend on the
// validator; the tests run with "make schema-test". They cover the
// agreement of the schema and the parser (a policy the parser accepts is
// valid, so a policy the schema rejects is rejected by the parser) and the
// rules the schema states: field names of each release, the envelope and the
// limits the release enforces.
//
// The schemas are generated from the field facts of the parser. With
// BPF_TETRAGON_CRDS=1 a test compares them with the CRDs of each release, which
// it downloads from the tag of the release, checks against a pinned digest and
// does not keep.
package schematest
