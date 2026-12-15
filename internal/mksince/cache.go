package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// cache reads the kernel files that gen.sh fetched, as <dir>/<tag>/<path>. A
// file that the tag does not have is recorded by gen.sh as <path>.missing.
// Every read is noted, for the source manifest.
type cache struct {
	dir  string
	used map[string]string // "tag/path" to the hex SHA-256, or "missing"
}

func newCache(dir string) *cache {
	return &cache{dir: dir, used: map[string]string{}}
}

// read returns a kernel file, or ok=false if the tag does not have it.
func (c *cache) read(tag, path string) (data string, ok bool, err error) {
	p := filepath.Join(c.dir, tag, path)
	key := tag + "/" + path
	b, err := os.ReadFile(p)
	if err == nil {
		c.used[key] = fmt.Sprintf("%x", sha256.Sum256(b))
		return string(b), true, nil
	}
	if _, err2 := os.Stat(p + ".missing"); err2 == nil {
		c.used[key] = "missing"
		return "", false, nil
	}
	return "", false, fmt.Errorf("%s was not fetched (run gen.sh): %w", key, err)
}

// need is read for a file that every tag must have.
func (c *cache) need(tag, path string) (string, error) {
	data, ok, err := c.read(tag, path)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", fmt.Errorf("%s/%s does not exist", tag, path)
	}
	return data, nil
}

// manifest lists the files that were read with their hashes, sorted by name.
func (c *cache) manifest() string {
	keys := make([]string, 0, len(c.used))
	for k := range c.used {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("# SHA-256 of every Linux source file that mksince read, from gen.sh.\n# Format: <sha256> <tag>/<path>; \"missing\" means the tag does not have the file. Generated; do not edit.\n")
	for _, k := range keys {
		fmt.Fprintf(&b, "%s %s\n", c.used[k], k)
	}
	return b.String()
}
