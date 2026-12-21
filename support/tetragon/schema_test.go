package tetragon

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// schemaReleases are the releases that have a schema file.
var schemaReleases = []Release{"v1.8.0", "v1.7.1", "v1.7.0"}

func TestSchemaGolden(t *testing.T) {
	for _, rel := range schemaReleases {
		t.Run(string(rel), func(t *testing.T) {
			got, err := buildSchema(rel)
			if err != nil {
				t.Fatal(err)
			}

			path := filepath.Join("..", "..", "schema", "tracingpolicy."+string(rel)+".json")

			if *update {
				if err := os.WriteFile(path, got, 0o644); err != nil {
					t.Fatal(err)
				}

				return
			}

			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			if !bytes.Equal(got, want) {
				t.Errorf("%s is out of date; run go generate ./support/tetragon", path)
			}
		})
	}
}

func TestSchemaUnsupportedRelease(t *testing.T) {
	if _, err := buildSchema("v0.1.0"); err == nil {
		t.Error("a schema for an unsupported release")
	}
}
