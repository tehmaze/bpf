package schematest

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"

	"github.com/tehmaze/bpf/seccomp/policy"
)

const (
	schemaPath = "../../../schema/seccomppolicy.v1alpha1.json"
	schemaID   = "https://tehmaze.github.io/bpf/schema/seccomppolicy.v1alpha1.json"
)

func compile(t *testing.T) *jsonschema.Schema {
	t.Helper()

	raw, err := os.ReadFile(schemaPath)
	if err != nil {
		t.Fatal(err)
	}

	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}

	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)

	if err := c.AddResource(schemaID, doc); err != nil {
		t.Fatal(err)
	}

	s, err := c.Compile(schemaID)
	if err != nil {
		t.Fatalf("the schema does not compile: %v", err)
	}

	return s
}

func TestSchemaMeta(t *testing.T) {
	raw, err := os.ReadFile(schemaPath)
	if err != nil {
		t.Fatal(err)
	}

	var head struct {
		Schema string `json:"$schema"`
		ID     string `json:"$id"`
	}

	if err := json.Unmarshal(raw, &head); err != nil {
		t.Fatal(err)
	}

	if head.Schema != "https://json-schema.org/draft/2020-12/schema" || head.ID != schemaID {
		t.Errorf("$schema %q, $id %q", head.Schema, head.ID)
	}

	compile(t)
}

// document is one YAML document of a fixture, with its text.
type document struct {
	file  string
	index int
	value any
}

// documents reads every document of a YAML file; ok is false for a file
// that is not valid YAML.
func documents(t *testing.T, path string) (docs []document, ok bool) {
	t.Helper()

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	dec := yaml.NewDecoder(bytes.NewReader(raw))

	for i := 0; ; i++ {
		var v any

		err := dec.Decode(&v)
		if errors.Is(err, io.EOF) {
			return docs, true
		}

		if err != nil {
			return nil, false
		}

		docs = append(docs, document{file: path, index: i, value: v})
	}
}

// validate checks a decoded YAML value against the schema, through JSON.
func validate(s *jsonschema.Schema, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}

	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return err
	}

	return s.Validate(inst)
}

// fixtureFiles lists the YAML files the schema is checked against.
func fixtureFiles(t *testing.T) []string {
	t.Helper()

	var files []string

	for _, glob := range []string{"../testdata/*.yaml", "../testdata/*/*.yaml", "../builtin/*.yaml"} {
		m, err := filepath.Glob(glob)
		if err != nil {
			t.Fatal(err)
		}

		files = append(files, m...)
	}

	sort.Strings(files)

	if len(files) < 15 {
		t.Fatalf("only %d fixtures found", len(files))
	}

	return files
}

// mustPass are the fixtures that are valid and that the schema must accept.
var mustPass = []string{
	"../testdata/docker-default.yaml",
	"../testdata/examples/actions.yaml",
	"../testdata/examples/allowlist.yaml",
	"../testdata/examples/args.yaml",
	"../testdata/tetragon/kept.yaml",
	"../builtin/internet-facing-daemon.yaml",
	"../testdata/examples/echo-server.yaml",
	"../testdata/layers/top.yaml",
}

// mustFail are fixtures that break rules the schema states.
var mustFail = []string{
	"../testdata/diag/unknown-field.yaml",
	"../testdata/diag/envelope.yaml",
	"../testdata/diag/missing.yaml",
	"../testdata/diag/selectors.yaml",
	"../testdata/diag/actions.yaml",
	"../testdata/diag/unsupported.yaml",
	"../testdata/diag/args.yaml",
	"../testdata/diag/layers.yaml",
	"../testdata/tetragon/rejected.yaml",
}

// TestFixturesAgainstSchema is oracle 8: examples, fixtures and the shipped
// baseline validate; and for every fixture document the schema and the
// library agree on what the schema can say.
func TestFixturesAgainstSchema(t *testing.T) {
	s := compile(t)

	for _, path := range fixtureFiles(t) {
		t.Run(strings.TrimPrefix(path, "../"), func(t *testing.T) {
			docs, ok := documents(t, path)
			if !ok {
				t.Skip("not YAML: the library reports its syntax error")
			}

			f, err := policy.ParseFile(path, policy.ParseOptions{})
			if err != nil {
				t.Fatalf("the library cannot parse it: %v", err)
			}

			if len(f.Documents) != len(docs) {
				t.Skipf("%d documents for the schema, %d for the library", len(docs), len(f.Documents))
			}

			schemaFails := 0

			for i, d := range docs {
				schemaErr := validate(s, d.value)
				goErrs := f.Documents[i].Validate(policy.Target{}).HasErrors()

				if schemaErr != nil {
					schemaFails++
				}

				// What the schema rejects the library rejects too; the library
				// also checks what a schema cannot (names, cycles, kernels).
				if !goErrs && schemaErr != nil {
					t.Errorf("document %d is accepted by the library but not by the schema:\n%v", i, schemaErr)
				}
			}

			if slicesContains(mustPass, path) && schemaFails != 0 {
				t.Errorf("%s: %d documents fail the schema", path, schemaFails)
			}

			if slicesContains(mustFail, path) && schemaFails == 0 {
				t.Errorf("%s: the schema accepts every document", path)
			}
		})
	}
}

func slicesContains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}

	return false
}

// TestSchemaRules checks single rules of the schema on small documents.
func TestSchemaRules(t *testing.T) {
	s := compile(t)

	const head = `
apiVersion: seccomp.tehmaze.github.io/v1alpha1
kind: SeccompPolicy
metadata: {name: x}
`

	for name, c := range map[string]struct {
		spec  string
		valid bool
	}{
		"minimal":                  {"spec: {defaultAction: Allow}", true},
		"errno default":            {"spec: {defaultAction: Errno, defaultArgError: EPERM}", true},
		"errno default needs code": {"spec: {defaultAction: Errno}", false},
		"stray default code":       {"spec: {defaultAction: Allow, defaultArgError: EPERM}", false},
		"unknown action":           {"spec: {defaultAction: Explode}", false},
		"tetragon action":          {"spec: {defaultAction: Override}", false},
		"rule errno":               {"spec: {defaultAction: Allow, rules: [{syscalls: [read], action: Errno, argError: -1}]}", true},
		"rule errno needs code":    {"spec: {defaultAction: Allow, rules: [{syscalls: [read], action: Errno}]}", false},
		"rule stray code":          {"spec: {defaultAction: Allow, rules: [{syscalls: [read], action: Allow, argError: EPERM}]}", false},
		"rule trace":               {"spec: {defaultAction: Allow, rules: [{syscalls: [read], action: Trace, argMessage: 7}]}", true},
		"rule stray message":       {"spec: {defaultAction: Allow, rules: [{syscalls: [read], action: Log, argMessage: 7}]}", false},
		"message range":            {"spec: {defaultAction: Allow, rules: [{syscalls: [read], action: Trace, argMessage: 70000}]}", false},
		"errno range":              {"spec: {defaultAction: Allow, rules: [{syscalls: [read], action: Errno, argError: 5000}]}", false},
		"selectors":                {`spec: {defaultAction: Allow, rules: [{syscalls: [read, "@open", "@systemd:mount", "!openat"], action: Allow}]}`, true},
		"first exclusion":          {`spec: {defaultAction: Allow, rules: [{syscalls: ["!read"], action: Allow}]}`, false},
		"upper case selector":      {`spec: {defaultAction: Allow, rules: [{syscalls: [Read], action: Allow}]}`, false},
		"empty selectors":          {`spec: {defaultAction: Allow, rules: [{syscalls: [], action: Allow}]}`, false},
		"matchArgs":                {`spec: {defaultAction: Allow, rules: [{syscalls: [socket], action: Errno, argError: EACCES, matchArgs: [{index: 0, operator: NotEqual, values: [AF_UNIX, 2, "AF_INET|1"], width: 64}]}]}`, true},
		"matchArgs empty":          {`spec: {defaultAction: Allow, rules: [{syscalls: [read], action: Allow, matchArgs: []}]}`, true},
		"matchArgs ranges":         {`spec: {defaultAction: Allow, rules: [{syscalls: [read], action: Allow, matchArgs: [{index: 2, operator: InRange, values: ["1:4", "0x10:0x20"]}]}]}`, true},
		"matchArgs bad range":      {`spec: {defaultAction: Allow, rules: [{syscalls: [read], action: Allow, matchArgs: [{index: 2, operator: InRange, values: ["4"]}]}]}`, false},
		"matchArgs masked":         {`spec: {defaultAction: Allow, rules: [{syscalls: [read], action: Allow, matchArgs: [{index: 2, operator: MaskedEqual, mask: 0xf0, values: [0x10]}]}]}`, true},
		"matchArgs masked no mask": {`spec: {defaultAction: Allow, rules: [{syscalls: [read], action: Allow, matchArgs: [{index: 2, operator: MaskedEqual, values: [0x10]}]}]}`, false},
		"matchArgs stray mask":     {`spec: {defaultAction: Allow, rules: [{syscalls: [read], action: Allow, matchArgs: [{index: 2, operator: Equal, mask: 1, values: [1]}]}]}`, false},
		"matchArgs one value":      {`spec: {defaultAction: Allow, rules: [{syscalls: [read], action: Allow, matchArgs: [{index: 2, operator: GreaterThan, values: [1, 2]}]}]}`, false},
		"matchArgs index":          {`spec: {defaultAction: Allow, rules: [{syscalls: [read], action: Allow, matchArgs: [{index: 6, operator: Equal, values: [1]}]}]}`, false},
		"matchArgs width":          {`spec: {defaultAction: Allow, rules: [{syscalls: [read], action: Allow, matchArgs: [{index: 0, operator: Equal, values: [1], width: 16}]}]}`, false},
		"matchArgs tetragon op":    {`spec: {defaultAction: Allow, rules: [{syscalls: [read], action: Allow, matchArgs: [{index: 0, operator: GT, values: [1]}]}]}`, false},
		"matchArgs string op":      {`spec: {defaultAction: Allow, rules: [{syscalls: [read], action: Allow, matchArgs: [{index: 0, operator: Prefix, values: ["/tmp"]}]}]}`, false},
		"matchArgs scalar values":  {`spec: {defaultAction: Allow, rules: [{syscalls: [read], action: Allow, matchArgs: [{index: 0, operator: Equal, values: 5}]}]}`, false},
		"matchArgs no index":       {`spec: {defaultAction: Allow, rules: [{syscalls: [read], action: Allow, matchArgs: [{operator: Equal, values: [5]}]}]}`, false},
		"extends":                  {`spec: {defaultAction: Allow, extends: [{builtin: internet-facing-daemon, drop: [ptrace, "@bpf"]}, {path: base.yaml, digest: "sha256:` + strings.Repeat("0a", 32) + `"}]}`, true},
		"extends neither":          {`spec: {defaultAction: Allow, extends: [{drop: [ptrace]}]}`, false},
		"extends both":             {`spec: {defaultAction: Allow, extends: [{builtin: x, path: y}]}`, false},
		"extends digest":           {`spec: {defaultAction: Allow, extends: [{builtin: x, digest: "sha256:abc"}]}`, false},
		"extends digest sha512":    {`spec: {defaultAction: Allow, extends: [{builtin: x, digest: "sha512:` + strings.Repeat("0a", 64) + `"}]}`, true},
		"extends digest list":      {`spec: {defaultAction: Allow, extends: [{builtin: x, digest: ["sha256:` + strings.Repeat("0a", 32) + `", "sha3-256:` + strings.Repeat("0b", 32) + `"]}]}`, true},
		"extends digest empty":     {`spec: {defaultAction: Allow, extends: [{builtin: x, digest: []}]}`, false},
		"extends digest bare hex":  {`spec: {defaultAction: Allow, extends: [{builtin: x, digest: ["` + strings.Repeat("0a", 32) + `"]}]}`, false},
		"extends digest short 512": {`spec: {defaultAction: Allow, extends: [{builtin: x, digest: "sha512:` + strings.Repeat("0a", 32) + `"}]}`, false},
		"extends empty drop":       {`spec: {defaultAction: Allow, extends: [{builtin: x, drop: []}]}`, false},
		"extends field":            {`spec: {defaultAction: Allow, extends: [{builtin: x, version: 2}]}`, false},
		"groups":                   {`spec: {defaultAction: Allow, groups: {"@a": [read]}}`, true},
		"group name":               {`spec: {defaultAction: Allow, groups: {"a": [read]}}`, false},
		"target":                   {`spec: {defaultAction: Allow, target: {architectures: [x86_64], kernel: 5.10, actionFallback: Downgrade}}`, true},
		"fallback value":           {`spec: {defaultAction: Allow, target: {actionFallback: Maybe}}`, false},
		"runtime flags":            {`spec: {defaultAction: Allow, runtime: {flags: [SECCOMP_FILTER_FLAG_LOG], listenerPath: /x}}`, true},
		"runtime flag value":       {`spec: {defaultAction: Allow, runtime: {flags: [WRONG]}}`, false},
		"bad arch action":          {`spec: {defaultAction: Allow, badArchAction: Errno}`, false},
		"unknown field":            {`spec: {defaultAction: Allow, rulez: []}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			var v any
			if err := yaml.Unmarshal([]byte(head+c.spec), &v); err != nil {
				t.Fatal(err)
			}

			err := validate(s, v)
			if (err == nil) != c.valid {
				t.Errorf("valid = %v, want %v: %v", err == nil, c.valid, err)
			}
		})
	}

	for name, doc := range map[string]string{
		"wrong apiVersion": "apiVersion: cilium.io/v1alpha1\nkind: SeccompPolicy\nmetadata: {name: x}\nspec: {defaultAction: Allow}",
		"wrong kind":       "apiVersion: seccomp.tehmaze.github.io/v1alpha1\nkind: TracingPolicy\nmetadata: {name: x}\nspec: {defaultAction: Allow}",
		"upper case name":  "apiVersion: seccomp.tehmaze.github.io/v1alpha1\nkind: SeccompPolicy\nmetadata: {name: X}\nspec: {defaultAction: Allow}",
		"no spec":          "apiVersion: seccomp.tehmaze.github.io/v1alpha1\nkind: SeccompPolicy\nmetadata: {name: x}",
	} {
		t.Run(name, func(t *testing.T) {
			var v any
			if err := yaml.Unmarshal([]byte(doc), &v); err != nil {
				t.Fatal(err)
			}

			if err := validate(s, v); err == nil {
				t.Error("the schema accepts it")
			}
		})
	}
}
