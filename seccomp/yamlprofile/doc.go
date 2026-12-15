// Package yamlprofile reads and writes the YAML seccomp policy formats of other tools.
//
// It holds the decoders and encoders that need a YAML parser, so that the
// seccomp package and the rest of the module stay free of dependencies. Two
// formats are covered. Both go to and from a [seccomp.Policy]:
//
//   - The SeccompProfile resource of the Kubernetes Security Profiles
//     Operator: [ParseSPO], [ParseSPOAll], [SPOProfile.Marshal] and
//     [MarshalSPO]. A baseProfileName is resolved through a [Resolver].
//   - The YAML policy of github.com/elastic/go-seccomp-bpf:
//     [ParseGoSeccomp] and [MarshalGoSeccomp].
//
// The Docker, containers-common and OCI JSON formats need no YAML and live
// in package seccomp (ParseDocker, Policy.MarshalDocker, ParseOCI).
//
// # Errors with positions
//
// The decoders walk the YAML node tree instead of unmarshalling into
// structs, so every error is an [*Error] with the line and column of the
// node it is about and the path of the field, such as
// "7:19: spec.architectures[0]: unsupported architecture". An unknown field
// is an error, which catches a misspelled key. A later layer, such as a
// policy language that wants to point at the line a rule came from, can
// reuse the same approach with the same YAML module.
//
// # The YAML module
//
// The module is go.yaml.in/yaml/v3, the continuation of gopkg.in/yaml.v3
// that the YAML organization maintains after the original was archived. It
// was chosen over the alternatives for three reasons.
//
//   - Node positions: its yaml.Node carries Line and Column for every
//     node, which is what error messages need. goccy/go-yaml has positions
//     too, through its AST, but its API is larger and moves faster.
//     sigs.k8s.io/yaml and gopkg.in/yaml.v2 convert to JSON or to plain
//     values and lose them.
//   - It is maintained, which gopkg.in/yaml.v3 is not, and has the same API,
//     so users who know that one can read this code.
//   - It is small and pure Go, with no dependencies of its own beyond the
//     standard library (and its test dependencies).
//
// The root module requires it for this package only; "go mod why" shows
// that nothing else imports it, and it is the only dependency of the
// seccomp tree besides golang.org/x/net and golang.org/x/sys.
//
// # Semantics that differ from a Policy
//
// A [seccomp.Policy] resolves rules that match the same call by the most
// restrictive action. The formats here do not all agree:
//
//   - go-seccomp-bpf takes the first group that matches. The decoder turns
//     that into an equivalent policy by cutting each rule down to the calls
//     that no earlier, less restrictive group already decided, which can
//     take many rules (see [ErrTooComplex]). The encoder orders its groups
//     from the most restrictive action to the least, so that both readings
//     coincide. The library builds a filter for one architecture. The
//     decoder follows what the policy says.
//   - The operator merges a baseProfileName by union: a call that the base
//     profile or the profile allows is allowed. [ParseSPO] does the same,
//     with the less restrictive action winning where both name a call.
//     Within one profile the usual most-restrictive rule holds.
//
// Encoders return an error wrapping [seccomp.ErrNotRepresentable] where the
// target cannot say what the policy says.
package yamlprofile
