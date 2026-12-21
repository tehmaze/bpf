// Package schematest checks the JSON Schema of Tetragon TracingPolicy files,
// schema/tracingpolicy.v1.8.0.json and schema/tracingpolicy.v1.7.1.json,
// with a third-party validator.
//
// It is a module of its own so that the library does not depend on the
// validator; the tests run with "make schema-test". They cover the
// agreement of the schema and the parser (a policy the parser accepts is
// valid, so a policy the schema rejects is rejected by the parser) and the
// rules the schema states: field names of each release, the envelope and the
// limits the release enforces.
package schematest
