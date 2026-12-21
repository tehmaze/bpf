package schematest

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"

	"github.com/tehmaze/bpf/support/tetragon"
)

// releases are the releases that have a schema file.
var releases = []tetragon.Release{"v1.8.0", "v1.7.1"}

func schemaPath(rel tetragon.Release) string {
	return "../../../schema/tracingpolicy." + string(rel) + ".json"
}

func schemaID(rel tetragon.Release) string {
	return "https://bpf.maze.io/schema/tracingpolicy." + string(rel) + ".json"
}

func compile(t *testing.T, rel tetragon.Release) *jsonschema.Schema {
	t.Helper()

	raw, err := os.ReadFile(schemaPath(rel))
	if err != nil {
		t.Fatal(err)
	}

	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}

	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)

	if err := c.AddResource(schemaID(rel), doc); err != nil {
		t.Fatal(err)
	}

	s, err := c.Compile(schemaID(rel))
	if err != nil {
		t.Fatalf("the schema does not compile: %v", err)
	}

	return s
}

func TestSchemaMeta(t *testing.T) {
	for _, rel := range releases {
		t.Run(string(rel), func(t *testing.T) {
			raw, err := os.ReadFile(schemaPath(rel))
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

			if head.Schema != "https://json-schema.org/draft/2020-12/schema" || head.ID != schemaID(rel) {
				t.Errorf("$schema %q, $id %q", head.Schema, head.ID)
			}

			compile(t, rel)
		})
	}
}

// document is one YAML document of a fixture: the decoded value for the
// schema and its text for the parser.
type document struct {
	value any
	text  []byte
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

	for {
		var n yaml.Node

		err := dec.Decode(&n)
		if errors.Is(err, io.EOF) {
			return docs, true
		}

		if err != nil {
			return nil, false
		}

		var v any
		if err := n.Decode(&v); err != nil {
			return nil, false
		}

		if v == nil {
			continue
		}

		text, err := yaml.Marshal(&n)
		if err != nil {
			t.Fatal(err)
		}

		docs = append(docs, document{value: v, text: text})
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

// fixtureFiles lists the example policies and fixtures of the parser, with
// the releases each is checked against: an example of one release only
// against it, the others against both.
func fixtureFiles(t *testing.T) map[string][]tetragon.Release {
	t.Helper()

	files := map[string][]tetragon.Release{}

	for _, rel := range releases {
		for _, glob := range []string{
			"../testdata/tetragon/" + string(rel) + "/*.yaml",
			"../testdata/tetragon/" + string(rel) + "/*/*.yaml",
			"../testdata/tetragon/" + string(rel) + "/*/*/*.yaml",
		} {
			m, err := filepath.Glob(glob)
			if err != nil {
				t.Fatal(err)
			}

			for _, f := range m {
				files[f] = []tetragon.Release{rel}
			}
		}
	}

	for _, glob := range []string{"../testdata/parse/*.yaml", "../testdata/fixtures/*.yaml", "../testdata/diff/*.yaml"} {
		m, err := filepath.Glob(glob)
		if err != nil {
			t.Fatal(err)
		}

		for _, f := range m {
			files[f] = releases
		}
	}

	if len(files) < 100 {
		t.Fatalf("only %d fixtures found", len(files))
	}

	return files
}

// TestFixturesAgainstSchema is the agreement oracle: the schema is a
// structural guard derived from the parser, so a document it rejects is
// rejected by the parser too. The parser checks more than the schema says.
func TestFixturesAgainstSchema(t *testing.T) {
	schemas := map[tetragon.Release]*jsonschema.Schema{}
	for _, rel := range releases {
		schemas[rel] = compile(t, rel)
	}

	files := fixtureFiles(t)

	names := make([]string, 0, len(files))
	for f := range files {
		names = append(names, f)
	}

	sort.Strings(names)

	var clean, rejected int

	for _, path := range names {
		docs, ok := documents(t, path)
		if !ok {
			continue
		}

		for _, rel := range files[path] {
			for i, d := range docs {
				_, libErr := tetragon.Parse(d.text, tetragon.ParseOptions{File: path, Release: rel, AllowUnsupported: true})
				schemaErr := validate(schemas[rel], d.value)

				switch {
				case schemaErr != nil && libErr == nil:
					t.Errorf("%s document %d (%s): the parser accepts it but the schema does not:\n%v", strings.TrimPrefix(path, "../"), i, rel, schemaErr)
				case schemaErr != nil:
					rejected++
				case libErr == nil:
					clean++
				}
			}
		}
	}

	if clean < 100 || rejected < 10 {
		t.Errorf("%d documents accepted by both, %d rejected by both; the corpus is too small to mean anything", clean, rejected)
	}
}

// mustPass are fixtures the parser reads cleanly and the schema must accept.
var mustPass = []string{
	"../testdata/parse/ok-minimal.yaml",
	"../testdata/parse/ok-selector-full.yaml",
	"../testdata/parse/ok-options.yaml",
	"../testdata/parse/ok-multi-doc.yaml",
}

func TestFixturesValid(t *testing.T) {
	s := compile(t, "v1.8.0")

	for _, path := range mustPass {
		docs, ok := documents(t, path)
		if !ok {
			t.Fatalf("%s is not YAML", path)
		}

		for i, d := range docs {
			if err := validate(s, d.value); err != nil {
				t.Errorf("%s document %d: %v", path, i, err)
			}
		}
	}
}

// TestSchemaRules checks single rules of the schemas on small documents.
func TestSchemaRules(t *testing.T) {
	const head = `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata: {name: x}
`

	type result struct {
		v180, v171 bool
	}

	both := result{true, true}
	neither := result{false, false}

	for name, c := range map[string]struct {
		doc  string
		want result
	}{
		"minimal":               {"spec: {kprobes: [{call: security_file_open}]}", both},
		"namespaced":            {"spec: {}", both},
		"unknown spec field":    {"spec: {kprobez: []}", neither},
		"unknown kprobe field":  {"spec: {kprobes: [{call: x, calls: y}]}", neither},
		"null lists":            {"spec: {kprobes: null}", both},
		"nodeSelector":          {"spec: {nodeSelector: {matchLabels: {a: b}}}", result{true, false}},
		"matchCmdArgs":          {"spec: {kprobes: [{call: x, selectors: [{matchCmdArgs: []}]}]}", result{true, false}},
		"argNewSymbol":          {"spec: {kprobes: [{call: x, selectors: [{matchActions: [{action: Set, argNewSymbol: a}]}]}]}", result{true, false}},
		"argFd":                 {"spec: {kprobes: [{call: x, selectors: [{matchActions: [{action: FollowFD, argFd: 1}]}]}]}", result{false, true}},
		"action in lower case":  {"spec: {kprobes: [{call: x, selectors: [{matchActions: [{action: sigkill}]}]}]}", both},
		"selector typo":         {"spec: {kprobes: [{call: x, selectors: [{matchPID: []}]}]}", neither},
		"four pid values":       {"spec: {kprobes: [{call: x, selectors: [{matchPIDs: [{operator: In, values: [1, 2, 3, 4]}]}]}]}", both},
		"five pid values":       {"spec: {kprobes: [{call: x, selectors: [{matchPIDs: [{operator: In, values: [1, 2, 3, 4, 5]}]}]}]}", result{false, true}},
		"tracepoint":            {"spec: {tracepoints: [{subsystem: raw_syscalls, event: sys_enter}]}", both},
		"tracepoint name":       {"spec: {tracepoints: [{subsystem: 'raw syscalls', event: sys_enter}]}", result{false, true}},
		"tracepoint no event":   {"spec: {tracepoints: [{subsystem: raw_syscalls}]}", neither},
		"kprobe no call":        {"spec: {kprobes: [{message: m}]}", neither},
		"lsmhook":               {"spec: {lsmhooks: [{hook: file_open, args: [{index: 0, type: file}], selectors: [{matchActions: [{action: Override, argError: -1}, {action: Post, imaHash: true}]}]}]}", both},
		"lsmhook null":          {"spec: {lsmhooks: null}", both},
		"lsmhook no hook":       {"spec: {lsmhooks: [{message: m}]}", neither},
		"lsmhook kprobe field":  {"spec: {lsmhooks: [{hook: file_open, call: security_file_open}]}", neither},
		"lsmhook selector typo": {"spec: {lsmhooks: [{hook: file_open, selectors: [{matchPID: []}]}]}", neither},
		"lsmhook v1.8 selector": {"spec: {lsmhooks: [{hook: file_open, selectors: [{matchCmdArgs: []}]}]}", result{true, false}},
		"uprobe":                {"spec: {uprobes: [{path: /bin/bash, symbols: [readline], args: [{index: 0, type: string}], selectors: [{matchActions: [{action: Set, argIndex: 0, argValue: 1}]}]}]}", both},
		"uprobe offsets":        {"spec: {uprobes: [{path: /bin/bash, offsets: [4660], refCtrOffsets: [100], addrs: [4198400]}]}", both},
		"uprobe return":         {"spec: {uprobes: [{path: /bin/bash, symbols: [readline], return: true, returnArg: {index: 0, type: string}}]}", both},
		"uprobe null":           {"spec: {uprobes: null}", both},
		"uprobe no path":        {"spec: {uprobes: [{symbols: [readline]}]}", neither},
		"uprobe kprobe field":   {"spec: {uprobes: [{path: /bin/bash, call: readline}]}", neither},
		"uprobe selector typo":  {"spec: {uprobes: [{path: /bin/bash, selectors: [{matchPID: []}]}]}", neither},
		"uprobe v1.8 selector":  {"spec: {uprobes: [{path: /bin/bash, selectors: [{matchUserCallers: []}]}]}", result{true, false}},
		"uprobe v1.8 action":    {"spec: {uprobes: [{path: /bin/bash, selectors: [{matchActions: [{action: Set, argNewSymbol: f, sopath: /lib/x.so}]}]}]}", result{true, false}},
		"unknown option":        {"spec: {options: [{name: whatever, value: '1'}]}", both},
		"option no name":        {"spec: {options: [{value: '1'}]}", neither},
		"label selector":        {"spec: {podSelector: {matchLabels: {a: b}}}", both},
		"bad label selector":    {"spec: {podSelector: {labels: {a: b}}}", neither},
	} {
		t.Run(name, func(t *testing.T) {
			doc := head + c.doc

			if name == "namespaced" {
				doc = strings.Replace(head, "kind: TracingPolicy", "kind: TracingPolicyNamespaced", 1) + c.doc
			}

			var v any
			if err := yaml.Unmarshal([]byte(doc), &v); err != nil {
				t.Fatal(err)
			}

			for rel, want := range map[tetragon.Release]bool{"v1.8.0": c.want.v180, "v1.7.1": c.want.v171} {
				if err := validate(compile(t, rel), v); (err == nil) != want {
					t.Errorf("%s: valid = %v, want %v: %v", rel, err == nil, want, err)
				}
			}
		})
	}

	for name, doc := range map[string]string{
		"wrong apiVersion": "apiVersion: cilium.io/v1\nkind: TracingPolicy\nmetadata: {name: x}\nspec: {}",
		"wrong kind":       "apiVersion: cilium.io/v1alpha1\nkind: SeccompPolicy\nmetadata: {name: x}\nspec: {}",
		"no spec":          "apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata: {name: x}",
		"no metadata":      "apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nspec: {}",
		"no name":          "apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata: {}\nspec: {}",
		"extra top field":  "apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata: {name: x}\nspec: {}\nextra: 1",
	} {
		t.Run(name, func(t *testing.T) {
			var v any
			if err := yaml.Unmarshal([]byte(doc), &v); err != nil {
				t.Fatal(err)
			}

			for _, rel := range releases {
				if err := validate(compile(t, rel), v); err == nil {
					t.Errorf("%s: the schema accepts it", rel)
				}
			}
		})
	}

	if !slices.Contains(releases, tetragon.ReleaseLatest) {
		t.Errorf("the newest release %s has no schema", tetragon.ReleaseLatest)
	}
}
