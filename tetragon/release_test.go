package tetragon

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestReleaseV170(t *testing.T) {
	if !ReleaseV170.Supported() {
		t.Error("v1.7.0 is not supported")
	}

	want := []Release{"v1.8.0", "v1.7.1", "v1.7.0"}
	if !slices.Equal(Releases, want) {
		t.Errorf("Releases = %v, want %v", Releases, want)
	}
}

func TestParseBTFTypeModuleRelease(t *testing.T) {
	doc := `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata: {name: x}
spec:
  kprobes:
  - call: fn
    syscall: false
    args:
    - {index: 0, type: int, btfType: foo, btfTypeModule: mod}
`

	for _, rel := range []Release{"v1.8.0", "v1.7.1"} {
		if _, err := Parse([]byte(doc), ParseOptions{Release: rel}); err != nil {
			t.Errorf("%s: %v", rel, err)
		}
	}

	_, err := Parse([]byte(doc), ParseOptions{Release: "v1.7.0"})

	var diags Diagnostics
	if !errors.As(err, &diags) {
		t.Fatalf("v1.7.0 accepted btfTypeModule: %v", err)
	}

	var found bool

	for _, d := range diags {
		found = found || (d.Code == CodeUnknownField && strings.Contains(d.Message, "btfTypeModule"))
	}

	if !found {
		t.Errorf("no unknown-field diagnostic naming btfTypeModule: %v", diags)
	}
}

func TestParseReturnArgActionPost(t *testing.T) {
	doc := `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata: {name: x}
spec:
  kprobes:
  - call: fn
    syscall: false
    returnArg: {index: 0, type: int}
    returnArgAction: Post
`

	ps, err := Parse([]byte(doc), ParseOptions{Release: "v1.7.0"})
	if err != nil {
		t.Fatalf("v1.7.0: %v", err)
	}

	if got := ps[0].Spec.KProbes[0].ReturnArgAction; got != string(ActionPost) {
		t.Errorf("ReturnArgAction = %q", got)
	}

	var warned bool

	for _, d := range ps[0].Diagnostics {
		warned = warned || (d.Severity == SeverityWarning && d.Code == CodeAction && strings.Contains(d.Message, "removed in Tetragon v1.7.1"))
	}

	if !warned {
		t.Errorf("no warning: %v", ps[0].Diagnostics)
	}

	for _, rel := range []Release{"v1.7.1", "v1.8.0"} {
		_, err := Parse([]byte(doc), ParseOptions{Release: rel})

		var diags Diagnostics
		if !errors.As(err, &diags) || !hasDiag(diags, "error", CodeAction, "spec.kprobes[0].returnArgAction") {
			t.Errorf("%s: want an action error, got %v", rel, err)
		}
	}
}

func TestParseNamespacedUprobe(t *testing.T) {
	doc := `apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata: {name: x, namespace: ns}
spec:
  uprobes:
  - path: /bin/bash
    symbols: [readline]
`

	ps, err := Parse([]byte(doc), ParseOptions{Release: "v1.7.0"})
	if err != nil {
		t.Fatalf("v1.7.0: %v", err)
	}

	var warned bool

	for _, d := range ps[0].Diagnostics {
		warned = warned || (d.Severity == SeverityWarning && d.Code == CodeRelease && strings.Contains(d.Message, "rejected from v1.7.1"))
	}

	if !warned {
		t.Errorf("v1.7.0: no warning: %v", ps[0].Diagnostics)
	}

	for _, rel := range []Release{"v1.7.1", "v1.8.0"} {
		_, err := Parse([]byte(doc), ParseOptions{Release: rel})

		var diags Diagnostics
		if !errors.As(err, &diags) || !hasDiag(diags, "error", CodeRelease, "spec.uprobes") {
			t.Errorf("%s: want a release error on spec.uprobes, got %v", rel, err)
		}
	}
}
