package tracingpolicy

import (
	"bytes"
	"errors"
	"io"
	"os"
	"regexp"
	"strconv"

	"go.yaml.in/yaml/v3"
)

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
//
// The policy is checked the way Tetragon checks one it loads: against the
// CRD schema of the release (unknown fields, enums, required fields), then
// against the limits and rules of the selector and sensor code. Where
// Tetragon is lenient the parser warns instead, and the warnings, like the
// infos, are in each Policy's Diagnostics. When any document has an error the
// result is nil and the error holds every diagnostic of the input.
func Parse(data []byte, opts ParseOptions) ([]*Policy, error) {
	rel := opts.Release
	if rel == "" {
		rel = ReleaseLatest
	}

	p := &parser{
		file:    opts.File,
		release: rel,
		rel:     releaseOf(rel),
		limits:  limitsByRelease[rel],
		allow:   opts.AllowUnsupported,
	}

	if !rel.Supported() {
		p.errorf(CodeRelease, nil, "", "Tetragon release %q is not supported; use one of %v", rel, Releases)

		return nil, p.diags
	}

	var policies []*Policy

	dec := yaml.NewDecoder(bytes.NewReader(data))

	for {
		var doc yaml.Node

		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			p.errorf(CodeStructure, yamlErrorNode(err), "", "%s", yamlErrorText(err))

			break
		}

		root := documentRoot(&doc)
		if root == nil {
			continue
		}

		p.derefs = 0
		start := len(p.diags)

		pol := p.document(root)
		if pol == nil {
			continue
		}

		sortDiags(p.diags[start:])

		for _, d := range p.diags[start:] {
			if d.Severity != SeverityError {
				pol.Diagnostics = append(pol.Diagnostics, d)
			}
		}

		policies = append(policies, pol)
	}

	if len(policies) == 0 && len(p.diags) == 0 {
		p.errorf(CodeStructure, nil, "", "no TracingPolicy document found")
	}

	if p.diags.HasErrors() {
		return nil, p.diags
	}

	return policies, nil
}

// ParseFile reads the file at path with Parse; opts.File defaults to path.
func ParseFile(path string, opts ParseOptions) ([]*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	if opts.File == "" {
		opts.File = path
	}

	return Parse(data, opts)
}

// documentRoot returns the content of a decoded document, or nil for an
// empty one.
func documentRoot(doc *yaml.Node) *yaml.Node {
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return nil
	}

	root := doc.Content[0]
	if root.Kind == yaml.ScalarNode && root.Tag == "!!null" {
		return nil
	}

	return root
}

var yamlErrorLine = regexp.MustCompile(`line (\d+)`)

// yamlErrorNode makes a node that carries the line of a YAML syntax error.
func yamlErrorNode(err error) *yaml.Node {
	m := yamlErrorLine.FindStringSubmatch(err.Error())
	if m == nil {
		return nil
	}

	line, convErr := strconv.Atoi(m[1])
	if convErr != nil {
		return nil
	}

	return &yaml.Node{Line: line, Column: 1}
}

// yamlErrorText cleans the prefix of a YAML error.
func yamlErrorText(err error) string {
	s := err.Error()
	if len(s) > 6 && s[:6] == "yaml: " {
		s = s[6:]
	}

	return s
}
