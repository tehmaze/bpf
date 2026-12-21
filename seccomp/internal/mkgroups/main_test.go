package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// TestGenerated checks that zgroups.go is what the generator writes for the
// committed groups.yaml.
func TestGenerated(t *testing.T) {
	data, err := os.ReadFile("../../policy/groups.yaml")
	if err != nil {
		t.Fatal(err)
	}

	fams, err := os.ReadFile("../../families.yaml")
	if err != nil {
		t.Fatal(err)
	}

	want, err := generate(data, fams)
	if err != nil {
		t.Fatal(err)
	}

	got, err := os.ReadFile("../../zgroups.go")
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(got, want) {
		t.Error("zgroups.go is out of date: run go generate in the seccomp directory")
	}
}

func TestExpandNestedAndExcluded(t *testing.T) {
	src := `
groups:
  a: {syscalls: [x, y, z]}
  b: {syscalls: ["@a", w, "!y"]}
  c: {syscalls: ["@b", "!@a", q]}
`

	out, err := generate([]byte(src), []byte("families: {}\n"))
	if err != nil {
		t.Fatal(err)
	}

	s := string(out)
	for _, want := range []string{
		`{name: "a", syscalls: []string{"x", "y", "z"}}`,
		`{name: "b", syscalls: []string{"w", "x", "z"}}`,
		`{name: "c", syscalls: []string{"q", "w"}}`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("output lacks %s:\n%s", want, s)
		}
	}
}

func TestExpandErrors(t *testing.T) {
	for name, src := range map[string]string{
		"cycle":   "groups:\n  a: {syscalls: ['@b']}\n  b: {syscalls: ['@a']}\n",
		"unknown": "groups:\n  a: {syscalls: ['@nope']}\n",
		"shape":   "groups:\n  a: {syscalls: ['@systemd:x']}\n",
	} {
		if _, err := generate([]byte(src), []byte("families: {}\n")); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestFamilies(t *testing.T) {
	out, err := generate([]byte("groups: {}\n"), []byte("families:\n  mkdir: [mkdirat, mkdir]\n"))
	if err != nil {
		t.Fatal(err)
	}

	if want := `{name: "mkdir", syscalls: []string{"mkdir", "mkdirat"}}`; !strings.Contains(string(out), want) {
		t.Errorf("output lacks %s:\n%s", want, out)
	}

	for name, fam := range map[string]string{
		"missing call": "families:\n  mkdir: [mkdirat]\n",
		"duplicate":    "families:\n  mkdir: [mkdir, mkdir]\n",
	} {
		if _, err := generate([]byte("groups: {}\n"), []byte(fam)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
