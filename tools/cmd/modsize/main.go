package main

import (
	"archive/zip"
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/mod/module"
	modzip "golang.org/x/mod/zip"
)

const mb = 1 << 20

func main() {
	var (
		limit = flag.Float64("max", 0, "fail when the zip is larger than this many MB (0: only report)")
		rev   = flag.String("rev", "HEAD", "git revision to build the zip from")
		dir   = flag.Bool("dir", false, "build the zip from the working tree instead of a git revision")
		keep  = flag.String("o", "", "write the zip to this file")
		top   = flag.Int("top", 8, "number of top-level directories to list")
	)

	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: modsize [-max MB] [-rev REV | -dir] [-o FILE] [-top N] [REPO]")
		flag.PrintDefaults()
	}
	flag.Parse()

	repo := "."
	if flag.NArg() > 0 {
		repo = flag.Arg(0)
	}

	size, err := run(repo, *rev, *dir, *keep, *top, *limit)
	if err != nil {
		fmt.Fprintln(os.Stderr, "modsize:", err)
		os.Exit(1)
	}

	if *limit > 0 && float64(size) > *limit*mb {
		fmt.Fprintf(os.Stderr, "modsize: the module zip is %.2f MB, over the limit of %.2f MB\n", float64(size)/mb, *limit)
		os.Exit(1)
	}
}

func run(repo, rev string, fromDir bool, keep string, top int, limit float64) (int64, error) {
	repo, err := filepath.Abs(repo)
	if err != nil {
		return 0, err
	}

	modPath, err := modulePath(repo)
	if err != nil {
		return 0, err
	}

	v := module.Version{Path: modPath, Version: "v0.0.0-modsize"}

	f, err := os.CreateTemp("", "modsize-*.zip")
	if err != nil {
		return 0, err
	}

	defer func() { _ = os.Remove(f.Name()) }()
	defer func() { _ = f.Close() }()

	src := repo

	if !fromDir {
		// CreateFromVCS does not recognise a git worktree, whose .git is a
		// file, so export the revision with git archive and zip that tree.
		tmp, err := os.MkdirTemp("", "modsize-*")
		if err != nil {
			return 0, err
		}

		defer func() { _ = os.RemoveAll(tmp) }()

		if err := exportRev(repo, rev, tmp); err != nil {
			return 0, err
		}

		src = tmp
	}

	if err := modzip.CreateFromDir(f, v, src); err != nil {
		return 0, fmt.Errorf("building the zip: %w", err)
	}

	st, err := f.Stat()
	if err != nil {
		return 0, err
	}

	if keep != "" {
		if err := copyFile(f, keep); err != nil {
			return 0, err
		}
	}

	dirs, files, err := contributors(f.Name(), v)
	if err != nil {
		return 0, err
	}

	fmt.Printf("module zip of %s: %.2f MB (%d bytes), %d files", modPath, float64(st.Size())/mb, st.Size(), files)

	if limit > 0 {
		fmt.Printf(", limit %.2f MB", limit)
	}

	fmt.Println()

	for i, d := range dirs {
		if i == top {
			break
		}

		fmt.Printf("  %-24s %8.2f MB compressed %8.2f MB raw %5d files\n", d.name, float64(d.packed)/mb, float64(d.raw)/mb, d.files)
	}

	return st.Size(), nil
}

// modulePath reads the module path from the go.mod file at the repository root.
func modulePath(repo string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(repo, "go.mod"))
	if err != nil {
		return "", err
	}

	for _, line := range strings.Split(string(raw), "\n") {
		if p, ok := strings.CutPrefix(strings.TrimSpace(line), "module "); ok {
			return strings.Trim(strings.TrimSpace(p), `"`), nil
		}
	}

	return "", fmt.Errorf("%s/go.mod has no module line", repo)
}

func copyFile(src *os.File, dst string) error {
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return err
	}

	out, err := os.Create(dst)
	if err != nil {
		return err
	}

	if _, err := io.Copy(out, src); err != nil {
		_ = out.Close()

		return err
	}

	return out.Close()
}

type contribution struct {
	name   string
	packed uint64
	raw    uint64
	files  int
}

// contributors sums the files of the zip by top-level directory, largest
// compressed size first. Files at the root count as ".".
func contributors(zipPath string, v module.Version) ([]contribution, int, error) {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = r.Close() }()

	prefix := v.Path + "@" + v.Version + "/"
	by := map[string]*contribution{}

	for _, f := range r.File {
		rel := strings.TrimPrefix(f.Name, prefix)

		name := "."
		if i := strings.IndexByte(rel, '/'); i >= 0 {
			name = path.Clean(rel[:i])
		}

		c := by[name]
		if c == nil {
			c = &contribution{name: name}
			by[name] = c
		}

		c.packed += f.CompressedSize64
		c.raw += f.UncompressedSize64
		c.files++
	}

	out := make([]contribution, 0, len(by))
	for _, c := range by {
		out = append(out, *c)
	}

	sort.Slice(out, func(i, j int) bool { return out[i].packed > out[j].packed })

	return out, len(r.File), nil
}

// exportRev writes the files of revision rev of the git repository at repo
// into dir.
func exportRev(repo, rev, dir string) error {
	var out, errb bytes.Buffer

	archive := exec.Command("git", "-C", repo, "archive", "--format=tar", rev)
	archive.Stdout = &out
	archive.Stderr = &errb

	if err := archive.Run(); err != nil {
		return fmt.Errorf("git archive %s: %w: %s", rev, err, strings.TrimSpace(errb.String()))
	}

	untar := exec.Command("tar", "-x", "-f", "-", "-C", dir)
	untar.Stdin = &out
	untar.Stderr = &errb

	if err := untar.Run(); err != nil {
		return fmt.Errorf("extracting %s: %w: %s", rev, err, strings.TrimSpace(errb.String()))
	}

	return nil
}
