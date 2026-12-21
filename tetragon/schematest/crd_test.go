package schematest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/tehmaze/bpf/tetragon"
)

// crdEnv is the environment variable that enables the test that downloads the
// CRDs, when set to "1".
const crdEnv = "BPF_TETRAGON_CRDS"

// crdURL is where a release keeps the CRD of a kind of policy.
const crdURL = "https://raw.githubusercontent.com/cilium/tetragon/%s/pkg/k8s/apis/cilium.io/client/crds/v1alpha1/cilium.io_%s.yaml"

// crds are the SHA-256 digests of the CRDs of each release.
var crds = map[tetragon.Release]map[string]string{
	"v1.8.0": {
		"tracingpolicies":           "d99daa68c99faeab6a32ea843ab9a381ea2f63666b26e265bf048ac0ab617869",
		"tracingpoliciesnamespaced": "716dc23df3c6b1fc95c766441252e697aa07ad2ba2437a3fadb3d3759d519c41",
	},
	"v1.7.1": {
		"tracingpolicies":           "21aef097670ccda504fa23e072292f9497e4d82575862a22acef9a5fc8b77e70",
		"tracingpoliciesnamespaced": "2d25afefa30872ea116ee491f3522b54c101259c15e7620290ba4e1a9ff4c33e",
	},
	"v1.7.0": {
		"tracingpolicies":           "a416e3acba7ec109bd3495367e4b3c9cf202edfd9a91330a6b485ff0f8c37b41",
		"tracingpoliciesnamespaced": "173a439c9932509e27daa4d0dbe96433299a123f82ba7d3dcdf6a3c8d46b3f14",
	},
}

// node is the part of a JSON Schema, ours or that of a CRD, that the
// comparison reads.
type node struct {
	Ref        string           `json:"$ref" yaml:"-"`
	Type       any              `json:"type" yaml:"type"`
	Properties map[string]*node `json:"properties" yaml:"properties"`
	Items      *node            `json:"items" yaml:"items"`
	Required   []string         `json:"required" yaml:"required"`
	Enum       []any            `json:"enum" yaml:"enum"`
	Examples   []any            `json:"examples" yaml:"-"`
	MaxItems   *int             `json:"maxItems" yaml:"maxItems"`
	Pattern    string           `json:"pattern" yaml:"pattern"`
	AnyOf      []*node          `json:"anyOf" yaml:"-"`
	Defs       map[string]*node `json:"$defs" yaml:"-"`
}

// types are the types a node allows other than null, which only the parser
// takes for an absent field.
func (n *node) types() []string {
	var ts []string

	switch t := n.Type.(type) {
	case string:
		ts = []string{t}
	case []any:
		for _, v := range t {
			if s := fmt.Sprint(v); s != "null" {
				ts = append(ts, s)
			}
		}
	}

	return ts
}

// crdDiff compares our schema with that of a CRD.
type crdDiff struct {
	defs map[string]*node

	// fields counts the fields compared, and open lists those our schema
	// says nothing about but the name.
	fields int
	open   []string

	diffs []string
}

func (d *crdDiff) addf(path, format string, args ...any) {
	d.diffs = append(d.diffs, path+": "+fmt.Sprintf(format, args...))
}

// resolve follows a reference, also when a null is allowed next to it.
func (d *crdDiff) resolve(n *node) *node {
	for _, a := range n.AnyOf {
		if a.Ref != "" {
			n = a
		}
	}

	if n.Ref != "" {
		return d.defs[strings.TrimPrefix(n.Ref, "#/$defs/")]
	}

	return n
}

// compare reports where ours differs from crd in the fields it has, and where
// ours refuses what crd accepts.
func (d *crdDiff) compare(path string, ours, crd *node) {
	ours = d.resolve(ours)

	if ts := ours.types(); len(ts) > 0 && !slices.Equal(ts, crd.types()) {
		d.addf(path, "type %v, in the CRD %v", ts, crd.types())
	}

	if ours.MaxItems != nil && (crd.MaxItems == nil || *ours.MaxItems < *crd.MaxItems) {
		d.addf(path, "at most %d items, which the CRD does not ask", *ours.MaxItems)
	}

	if ours.Pattern != "" && ours.Pattern != crd.Pattern {
		d.addf(path, "pattern %q, in the CRD %q", ours.Pattern, crd.Pattern)
	}

	if len(ours.Examples) > 0 && len(crd.Enum) > 0 {
		d.names(path+" value", stringsOf(ours.Examples), stringsOf(crd.Enum))
	}

	if ours.Items != nil {
		if crd.Items == nil {
			d.addf(path, "an array, not in the CRD")
			return
		}

		d.compare(path+"[]", ours.Items, crd.Items)
	}

	if ours.Properties == nil {
		return
	}

	for _, r := range ours.Required {
		if !slices.Contains(crd.Required, r) {
			d.addf(path, "%s is required, but not by the CRD", r)
		}
	}

	d.names(path+" field", slices.Collect(maps.Keys(ours.Properties)), slices.Collect(maps.Keys(crd.Properties)))

	for _, name := range slices.Sorted(maps.Keys(ours.Properties)) {
		c := crd.Properties[name]
		if c == nil {
			continue
		}

		d.fields++

		o := d.resolve(ours.Properties[name])
		if o.Properties == nil && c.Properties != nil || o.Items == nil && c.Items != nil && c.Items.Properties != nil {
			d.open = append(d.open, path+"."+name)
		}

		d.compare(path+"."+name, o, c)
	}
}

// names reports the names only one side has.
func (d *crdDiff) names(what string, ours, crd []string) {
	slices.Sort(ours)
	slices.Sort(crd)

	for _, n := range ours {
		if !slices.Contains(crd, n) {
			d.addf(what, "%s is not in the CRD", n)
		}
	}

	for _, n := range crd {
		if !slices.Contains(ours, n) {
			d.addf(what, "%s of the CRD is missing", n)
		}
	}
}

func stringsOf(vs []any) []string {
	ss := make([]string, len(vs))
	for i, v := range vs {
		ss[i] = fmt.Sprint(v)
	}

	return ss
}

// fetchCRD downloads the CRD of a kind of policy from the tag of a release and
// returns its schema.
func fetchCRD(t *testing.T, rel tetragon.Release, kind string) *node {
	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf(crdURL, rel, kind), nil)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s: %s", req.URL, resp.Status)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		t.Fatal(err)
	}

	sum := sha256.Sum256(raw)
	if got, want := hex.EncodeToString(sum[:]), crds[rel][kind]; got != want {
		t.Fatalf("%s has SHA-256 %s, want %s", req.URL, got, want)
	}

	var crd struct {
		Spec struct {
			Versions []struct {
				Name   string `yaml:"name"`
				Schema struct {
					OpenAPI *node `yaml:"openAPIV3Schema"`
				} `yaml:"schema"`
			} `yaml:"versions"`
		} `yaml:"spec"`
	}

	if err := yaml.Unmarshal(raw, &crd); err != nil {
		t.Fatal(err)
	}

	for _, v := range crd.Spec.Versions {
		if v.Name == "v1alpha1" && v.Schema.OpenAPI != nil {
			return v.Schema.OpenAPI
		}
	}

	t.Fatalf("%s has no schema for v1alpha1", req.URL)

	return nil
}

// TestCRD compares the schema of each release, which is generated from the
// field facts of the parser, with the CRDs that Tetragon ships at the tag of
// the release. It checks the names of the fields and actions both ways, and that
// our schema asks for nothing the CRD does not. A field that only the CRD
// requires is no difference: the schema leaves those to the parser.
func TestCRD(t *testing.T) {
	if os.Getenv(crdEnv) != "1" {
		t.Skipf("set %s=1 to download the CRDs of Tetragon", crdEnv)
	}

	for _, rel := range tetragon.Releases {
		for _, kind := range []string{"tracingpolicies", "tracingpoliciesnamespaced"} {
			t.Run(string(rel)+"/"+kind, func(t *testing.T) {
				raw, err := os.ReadFile(schemaPath(rel))
				if err != nil {
					t.Fatal(err)
				}

				var ours node
				if err := json.Unmarshal(raw, &ours); err != nil {
					t.Fatal(err)
				}

				d := &crdDiff{defs: ours.Defs}
				d.compare("spec", ours.Properties["spec"], fetchCRD(t, rel, kind).Properties["spec"])

				for _, s := range d.diffs {
					t.Error(s)
				}

				if d.fields == 0 {
					t.Error("no field was compared")
				}

				t.Logf("%d fields compared; by name only: %s", d.fields, strings.Join(d.open, ", "))
			})
		}
	}
}
