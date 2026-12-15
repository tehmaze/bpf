// Package schematest checks the JSON Schema of the policy language,
// schema/seccomppolicy.v1alpha1.json, with a third-party validator.
//
// It is a module of its own so that the library does not depend on the
// validator; the tests run with "make schema-test". They cover oracle 8 of
// the design: every example, fixture and shipped baseline validates, the
// schema and the Go checks agree where the schema can express the rule (a
// document the library accepts is valid, a document the schema rejects is
// rejected by the library), and the schema rejects what it should.
package schematest
