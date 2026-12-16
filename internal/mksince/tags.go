package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// tagsFile lists the mainline tags the tables look at, oldest first, one per
// line; "#" starts a comment. gen.sh reads it too.
const tagsFile = "tags.txt"

// tagList is the content of the tags file, set by useTags.
var tagList []string

// useTags reads the tags file of the testdata directory dir; generate and
// derive call it before anything asks for tags.
func useTags(dir string) error {
	ts, err := readTags(filepath.Join(dir, tagsFile))
	if err != nil {
		return err
	}
	tagList = ts
	return nil
}

// tags lists every mainline tag the tables look at, oldest first.
func tags() []string {
	if tagList == nil {
		panic("mksince: tags used before useTags")
	}
	return tagList
}

// readTags reads a tags file and checks that it starts at the floor and goes
// up one release at a time, so that a new release cannot leave a gap.
func readTags(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var ts []string
	var prev version
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		v, err := parseVersion(line)
		if err != nil || line != "v"+v.String() {
			return nil, fmt.Errorf("%s: bad tag %q", path, line)
		}
		switch {
		case len(ts) == 0 && v != floor:
			return nil, fmt.Errorf("%s: starts at %s, want v%s", path, line, floor)
		case len(ts) > 0 && v != (version{prev.major, prev.minor + 1}) && v != (version{prev.major + 1, 0}):
			return nil, fmt.Errorf("%s: %s does not follow %s", path, line, ts[len(ts)-1])
		}
		ts, prev = append(ts, line), v
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(ts) == 0 {
		return nil, fmt.Errorf("%s: no tags", path)
	}
	return ts, nil
}

// newestTag is the last tag of tags.
func newestTag() string { t := tags(); return t[len(t)-1] }

// verifierTags are the tags whose kernel/bpf/verifier.c is read, for the
// features that have no uapi constant: v4.19 and v6.5 bracket the cpu v4
// additions of v6.6, and the rest are the releases since then. gen.sh fetches
// verifier.c at every tag, for the limits as well.
func verifierTags() []string {
	ts := []string{"v4.19", "v6.5"}
	for _, t := range tags() {
		if v, _ := parseVersion(t); !v.less(version{6, 6}) {
			ts = append(ts, t)
		}
	}
	return ts
}

// releaseRef matches the ref of a final mainline release in "git ls-remote
// --tags" output: refs/tags/v7.4, not v7.4-rc1 and not the peeled v7.4^{}.
var releaseRef = regexp.MustCompile(`\trefs/tags/(v[0-9]+\.[0-9]+)$`)

// newTags returns the releases in ls-remote output r that come after the
// last of have, oldest first. They must continue have without a gap, so that
// the tags file stays valid.
func newTags(r io.Reader, have []string) ([]string, error) {
	last, err := parseVersion(have[len(have)-1])
	if err != nil {
		return nil, err
	}
	var vs []version
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		m := releaseRef.FindStringSubmatch(strings.TrimSpace(sc.Text()))
		if m == nil {
			continue
		}
		if v, err := parseVersion(m[1]); err == nil && last.less(v) {
			vs = append(vs, v)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	slices.SortFunc(vs, func(a, b version) int {
		switch {
		case a.less(b):
			return -1
		case b.less(a):
			return 1
		}
		return 0
	})
	vs = slices.Compact(vs)
	var out []string
	prev := last
	for _, v := range vs {
		if v != (version{prev.major, prev.minor + 1}) && v != (version{prev.major + 1, 0}) {
			return nil, fmt.Errorf("release v%s does not follow v%s", v, prev)
		}
		out, prev = append(out, "v"+v.String()), v
	}
	return out, nil
}
