package main

import (
	"bytes"
	"strings"
	"testing"
)

// TestNotEvaluatedShown checks that no command passes over a part of the policy
// that is not evaluated: the warning is printed without -W.
func TestNotEvaluatedShown(t *testing.T) {
	const (
		digests = "../../testdata/parse/ok-uprobe-digests.yaml"
		fd      = "../../testdata/parse/ok-followfd-v170.yaml"
	)

	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"validate", []string{"validate", digests}, "binaryDigests is not evaluated"},
		{"lint", []string{"lint", "-profile", "mainline-6.12", digests}, "binaryDigests is not evaluated"},
		{"diff", []string{"diff", digests, digests}, "binaryDigests is not evaluated"},
		{"test", []string{"test", "-policy", digests, "-"}, "binaryDigests is not evaluated"},
		{"explain", []string{"explain", "-policy", digests, "-"}, "binaryDigests is not evaluated"},
		{"coverage", []string{"coverage", "-policy", digests, "-"}, "binaryDigests is not evaluated"},
		{"fd action", []string{"validate", "-release", "v1.7.0", fd}, "FollowFD is not evaluated"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer

			run(tc.args, strings.NewReader(""), &out, &out)

			if !strings.Contains(out.String(), tc.want) {
				t.Errorf("no %q in %q", tc.want, out.String())
			}
		})
	}
}
