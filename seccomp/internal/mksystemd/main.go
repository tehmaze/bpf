package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"go/format"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// release pins one systemd release: the commit its tag points at and the
// files the tables come from, each with its SHA-256.
type release struct {
	// number is the systemd release (the major version), tag the patch
	// release the tables are taken from (the one the oracle distro ships),
	// repo the GitHub repository of the tag and commit what the tag points at.
	number int
	repo   string
	tag    string
	commit string

	// utilSum is the hash of src/shared/seccomp-util.c.
	utilSum string

	// listPath is the path of the syscall list the @known group includes
	// (empty before v247, which has no @known), listSum its hash.
	listPath string
	listSum  string
}

const (
	// listShared is the list of v247 (the generator of syscall-list.h
	// reads it); v248 and later keep it as a syscall-list.txt.
	listShared = "src/shared/syscall-names.text"

	listBasic    = "src/basic/syscall-list.txt"
	listOverride = "src/include/override/sys/syscall-list.txt"
)

// releases is the pinned list, oldest first: every release from 245 to the
// newest one. The tag of a release is its newest patch release, except where
// an oracle distro ships an older one and the table is verified against it
// (Ubuntu 20.04: 245.4, Ubuntu 22.04: 249.11, Debian 12: 252.39, Ubuntu 24.04:
// 255.4, Fedora 41: 256.17, Debian 13: 257.13, Fedora 43: 258.11, Ubuntu
// 26.04: 259.9). Releases up to 255 are taken from systemd-stable, newer ones
// from systemd. The commits are the targets of the annotated tags
// (git ls-remote ... 'refs/tags/vN.M^{}').
var releases = []release{
	{number: 245, repo: "systemd-stable", tag: "v245.4", commit: "2c4229221c77e3bcc7d32418d8adf1efce3ba962", utilSum: "41a6445f5823bea6b9a2b7850636e07c1a396a0e90548c64bc4fc714b534597c", listPath: "", listSum: ""},
	{number: 246, repo: "systemd-stable", tag: "v246.15", commit: "cfd14c65374027b34dbbc4f0551456c5dc2d1f61", utilSum: "bbcbf4134593a3840d50cd7dd8d564cfe7116ae02ea93cdc861a35ef979bb6b8", listPath: "", listSum: ""},
	{number: 247, repo: "systemd-stable", tag: "v247.6", commit: "fca334fb072545e2db8a81a51f8d1ab343fb610f", utilSum: "77c367a6f603ef894dd16cd5b1484bcf7ffbbf5cb68c8b9981ff403e6a5c7ffb", listPath: listShared, listSum: "2b8bb10712e16b23a1c5f4c45b135ea83ec93e556e83de7f8bcf305ad598aebd"},
	{number: 248, repo: "systemd-stable", tag: "v248.10", commit: "dd32eb28a01441339ff88ec25905f40bd01d258d", utilSum: "7ddabec9355e47e9cd113e029c9073cd2150c8fdad94740bf48f0ef3e979d015", listPath: listBasic, listSum: "83cb7b744d6edf875e0b132718d4d60c59c42df94e3a27aedc88f5c27b30bb67"},
	{number: 249, repo: "systemd-stable", tag: "v249.11", commit: "5d125aae0cc9be0ac5abb8ab8e5081d27e1377a4", utilSum: "7ddabec9355e47e9cd113e029c9073cd2150c8fdad94740bf48f0ef3e979d015", listPath: listBasic, listSum: "83cb7b744d6edf875e0b132718d4d60c59c42df94e3a27aedc88f5c27b30bb67"},
	{number: 250, repo: "systemd-stable", tag: "v250.9", commit: "1d5e0e9910500f3c3584485f77bfc35e601036e3", utilSum: "2bff0f942b2366c12af5c7c5cc2a9c25f3e0a454bb1b36aa2935085188e3451c", listPath: listBasic, listSum: "e6b987f530f35377f077bf798bcb71f47c9fa654b84540975b4acae7a736ca84"},
	{number: 251, repo: "systemd-stable", tag: "v251.16", commit: "5f8a449eab97ee6ba9a9171a7b4600d076f94505", utilSum: "6a60176e304264011197740cb9c9ffb54fc28ead209a2f12e46fd3cf505a0c58", listPath: listBasic, listSum: "dfb2abaa322b966fbaa50ebc790d34ebd07bc3713d39a5931e6bc44330d0e77b"},
	{number: 252, repo: "systemd-stable", tag: "v252.39", commit: "654c59868921cb50c0dd4c349165bb9066a79958", utilSum: "9b22238bb4ce014f180b4b2092c7788944f419a76277de7ebdfc75fe2ac6982b", listPath: listBasic, listSum: "721c2f1da9092ad404da73a64511efca58258b888edc9651349990c65b2a88d2"},
	{number: 253, repo: "systemd-stable", tag: "v253.6", commit: "47281053e4a9e56a78669effff1695cb26f55160", utilSum: "0f6ed8fcdb49cd37e7692e5e53e9e42dbf50928451985440170806f00b8694bb", listPath: listBasic, listSum: "ae1cd395a47d9c549ef8293060e8fcef263e9611e8fc0e86e60424e783753a78"},
	{number: 254, repo: "systemd-stable", tag: "v254.10", commit: "4cef472e9bde23c40fbc770534462f5b56981b4e", utilSum: "dc1aab7a258bb055255f9856e5de9243569b656be9a9ea0266183ef84627cb3c", listPath: listBasic, listSum: "f0d42cd25408eccf34a63a166f902c61f427758a4fa8475034fe08eedcd91fb5"},
	{number: 255, repo: "systemd-stable", tag: "v255.4", commit: "387a14a7b67b8b76adaed4175e14bb7e39b2f738", utilSum: "b97066aee652ea9ff26c9f4c331de0f149686911d11f813fc553e87bbec6bfa8", listPath: listBasic, listSum: "f0d42cd25408eccf34a63a166f902c61f427758a4fa8475034fe08eedcd91fb5"},
	{number: 256, repo: "systemd", tag: "v256.17", commit: "009adf6c0e435376c80fbc11675d581e0a94d350", utilSum: "e69bd95f6e746d58e031801574da3cee86e635f0e6b79db45c4acc994ad8dd1f", listPath: listBasic, listSum: "e02df6e3c6c49a55149ac6f3d5c4de31cb44d781cdebf1b8abc70ea3dbf51e0c"},
	{number: 257, repo: "systemd", tag: "v257.13", commit: "70b5d110be7702afc4dbce012f60d49506d513da", utilSum: "32655e417895e85bdc3f177aae5443ba75b672a52560afdca89b8a9bac0d3e6e", listPath: listBasic, listSum: "a5db8f760b3be4c83c129746082686f92a3ee02e5165e91f51cc1650b820161f"},
	{number: 258, repo: "systemd", tag: "v258.11", commit: "23799eb9be13c9726c707c9fd7239d99dc25889d", utilSum: "013be9296c46c6c2a0075fc9b71c7d813098515f47efce0d223f2a9173a2addf", listPath: listOverride, listSum: "36644a4877ccc14a37aa93557fcccea08e516cf0c0e4a5f2388987e05d269a5b"},
	{number: 259, repo: "systemd", tag: "v259.9", commit: "63c0371fa71ae32ba02f05f90658bc40aaa19168", utilSum: "0e51a3726d9d3afb556730aefb7a4da372bf22be454a81d2cf8f5a210b482f52", listPath: listOverride, listSum: "262e588f6110c95c380276968e93358eec0b13b3afa18fe5ccd84c6d1fd856af"},
	{number: 260, repo: "systemd", tag: "v260.5", commit: "84ff4f0dff41c26472cd48c4c4955c2d77f5ac08", utilSum: "be7d557919811ba5ef8b4ae6f0cedbce8688f5c6ae335d24cb8770866d070bc0", listPath: listOverride, listSum: "262e588f6110c95c380276968e93358eec0b13b3afa18fe5ccd84c6d1fd856af"},
	{number: 261, repo: "systemd", tag: "v261.2", commit: "4925d9f07fc697efccd98a93046ff535b8832445", utilSum: "90ba89634a3b9eb45bebfdd36a6e69079336824dedf0e511de9c4d97561e2747", listPath: listOverride, listSum: "b62ba6da00086085f295051ec3b42534d15d17d92d1b8a32cd38ba957f331968"},
	{number: 262, repo: "systemd", tag: "v262.2", commit: "63511d7283d7d0e2a2fc28075481afaf1a7be8f5", utilSum: "08ce8760eb98ca7e4a87ecff12ef8ef612febbaf05fc2967ebdd0322d63060a8", listPath: listOverride, listSum: "05fc87cedc871f11548e8f6291f8322e1ce7e9b29618f539f04590f8e0a541f7"},
}

const utilPath = "src/shared/seccomp-util.c"

// group is one entry of syscall_filter_sets.
type group struct {
	name    string
	members []string
}

func main() {
	cache := flag.String("cache", "", "directory for fetched sources (default: bpf-mksystemd under the user cache directory)")
	out := flag.String("o", "zsystemd.go", "output file")
	printSums := flag.Bool("print-sums", false, "print the SHA-256 of every source instead of failing on a mismatch")
	builds := flag.Bool("builds", false, "write the tables of the distribution builds from the committed systemd-analyze listings (offline) instead of the upstream ones")
	testdata := flag.String("testdata", filepath.Join("testdata", "systemd"), "directory of the oracle goldens, for -builds")
	flag.Parse()

	if *builds {
		if err := writeBuilds(*testdata, *out, *printSums); err != nil {
			fatal(err)
		}

		return
	}

	if *cache == "" {
		dir, err := os.UserCacheDir()
		if err != nil {
			fatal(err)
		}

		*cache = filepath.Join(dir, "bpf-mksystemd")
	}

	var buf bytes.Buffer

	writeHeader(&buf)

	for _, r := range releases {
		util, err := fetch(*cache, r, utilPath, r.utilSum, *printSums)
		if err != nil {
			fatal(err)
		}

		var list []byte

		if r.listPath != "" {
			list, err = fetch(*cache, r, r.listPath, r.listSum, *printSums)
			if err != nil {
				fatal(err)
			}
		}

		groups, err := extract(string(util), string(list))
		if err != nil {
			fatal(fmt.Errorf("%s: %w", r.tag, err))
		}

		writeRelease(&buf, r, groups)
	}

	buf.WriteString("}\n")

	src, err := format.Source(buf.Bytes())
	if err != nil {
		fatal(fmt.Errorf("format: %w\n%s", err, buf.String()))
	}

	if err := os.WriteFile(*out, src, 0o644); err != nil { //nolint:gosec // a source file
		fatal(err)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "mksystemd:", err)
	os.Exit(1)
}

func writeHeader(buf *bytes.Buffer) {
	buf.WriteString(`// Code generated by internal/mksystemd; DO NOT EDIT.

// The system call group tables in this file are derived from systemd
// (https://github.com/systemd/systemd), Copyright The systemd Authors,
// licensed under the GNU Lesser General Public License, version 2.1 or
// later (LGPL-2.1-or-later). Only the lists of system call names are taken,
// from the syscall_filter_sets table of src/shared/seccomp-util.c and the
// syscall list that table includes, each at the commit its release tag points
// at. The sources and their hashes are listed in testdata/systemd/SOURCES.md.

package seccomp

// systemdTables holds the group tables of the pinned systemd releases,
// oldest first. A member is a system call name or the name of another group.
var systemdTables = []systemdTable{
`)
}

func writeRelease(buf *bytes.Buffer, r release, groups []group) {
	fmt.Fprintf(buf, "\t{\n\t\trelease: %d,\n\t\ttag:     %q,\n\t\tcommit:  %q,\n\t\tgroups: []systemdGroup{\n", r.number, r.tag, r.commit)

	for _, g := range groups {
		fmt.Fprintf(buf, "\t\t\t{name: %q, members: ", g.name)
		writeStrings(buf, g.members)
		buf.WriteString("},\n")
	}

	buf.WriteString("\t\t},\n\t},\n")
}

// writeStrings writes members as one Go string expression of
// space-separated names, wrapped at about 90 columns.
func writeStrings(buf *bytes.Buffer, members []string) {
	if len(members) == 0 {
		buf.WriteString(`""`)

		return
	}

	var lines []string

	cur := ""

	for _, m := range members {
		if cur != "" && len(cur)+1+len(m) > 90 {
			lines = append(lines, cur)
			cur = ""
		}

		if cur != "" {
			cur += " "
		}

		cur += m
	}

	lines = append(lines, cur)

	if len(lines) == 1 {
		fmt.Fprintf(buf, "%q", lines[0])

		return
	}

	for i, l := range lines {
		sep := " "
		if i == len(lines)-1 {
			sep = ""
		}

		fmt.Fprintf(buf, "\n\t\t\t\t%q+", l+sep)
	}

	// Drop the trailing plus of the last line.
	b := buf.Bytes()
	buf.Truncate(len(b) - 1)
}

// fetch returns the file at path of the release's commit, from the cache or
// from raw.githubusercontent.com, after checking its SHA-256.
func fetch(cache string, r release, path, want string, printSums bool) ([]byte, error) {
	file := filepath.Join(cache, r.repo, r.commit, filepath.FromSlash(path))

	data, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		url := "https://raw.githubusercontent.com/systemd/" + r.repo + "/" + r.commit + "/" + path

		data, err = download(url)
		if err != nil {
			return nil, err
		}

		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil { //nolint:gosec // a cache directory
			return nil, err
		}

		if err := os.WriteFile(file, data, 0o644); err != nil { //nolint:gosec // a cache file
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}

	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])

	if printSums {
		fmt.Printf("%s %s %s\n", r.tag, path, got)
	} else if got != want {
		return nil, fmt.Errorf("%s %s: sha256 %s, pinned %s", r.tag, path, got, want)
	}

	return data, nil
}

func download(url string) ([]byte, error) {
	client := &http.Client{Timeout: 60 * time.Second}

	resp, err := client.Get(url) //nolint:noctx // a one-shot generator
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}

	return io.ReadAll(resp.Body)
}

var (
	blockComment = regexp.MustCompile(`(?s)/\*.*?\*/`)
	lineComment  = regexp.MustCompile(`//[^\n]*`)
	entryStart   = regexp.MustCompile(`^\s*\[SYSCALL_FILTER_SET_\w+\]\s*=\s*\{`)
	nameField    = regexp.MustCompile(`\.name\s*=\s*"(@[a-z0-9-]+)"`)
	literal      = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"`)
	includeList  = regexp.MustCompile(`^\s*#\s*include\s+"syscall-list\.(h|inc)"`)
)

// extract reads the groups of syscall_filter_sets out of util, the text of
// seccomp-util.c, expanding the include of the syscall list with list.
func extract(util, list string) ([]group, error) {
	const head = "const SyscallFilterSet syscall_filter_sets["

	start := strings.Index(util, head)
	if start < 0 {
		return nil, errors.New("syscall_filter_sets not found")
	}

	end := strings.Index(util[start:], "\n};")
	if end < 0 {
		return nil, errors.New("end of syscall_filter_sets not found")
	}

	body := util[start : start+end]
	body = blockComment.ReplaceAllString(body, "")
	body = lineComment.ReplaceAllString(body, "")

	var listNames []string

	for _, l := range strings.Split(list, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			listNames = append(listNames, l)
		}
	}

	var (
		groups []group
		cur    *group
		inVal  bool
		skip   []bool // preprocessor conditional stack: true when skipping
	)

	skipping := func() bool {
		for _, s := range skip {
			if s {
				return true
			}
		}

		return false
	}

	for _, line := range strings.Split(body, "\n") {
		trim := strings.TrimSpace(line)

		// A tiny preprocessor: the tables are for builds on the
		// architectures this package knows, which excludes the s390-only
		// names, and glibc and kernel headers recent enough to define
		// __NR_statx.
		switch {
		case strings.HasPrefix(trim, "#if") || strings.HasPrefix(trim, "#ifdef"):
			cond, err := evalCond(trim)
			if err != nil {
				return nil, err
			}

			skip = append(skip, !cond)

			continue
		case strings.HasPrefix(trim, "#else"):
			if len(skip) == 0 {
				return nil, errors.New("#else without #if")
			}

			skip[len(skip)-1] = !skip[len(skip)-1]

			continue
		case strings.HasPrefix(trim, "#endif"):
			if len(skip) == 0 {
				return nil, errors.New("#endif without #if")
			}

			skip = skip[:len(skip)-1]

			continue
		}

		if skipping() {
			continue
		}

		if includeList.MatchString(line) {
			if cur == nil || !inVal {
				return nil, errors.New("syscall list included outside a value")
			}

			if len(listNames) == 0 {
				return nil, errors.New("syscall list included but none given")
			}

			cur.members = append(cur.members, listNames...)

			continue
		}

		if strings.HasPrefix(trim, "#") {
			return nil, fmt.Errorf("unhandled preprocessor line %q", trim)
		}

		if entryStart.MatchString(line) {
			groups = append(groups, group{})
			cur = &groups[len(groups)-1]
			inVal = false

			continue
		}

		if cur == nil {
			continue
		}

		if m := nameField.FindStringSubmatch(line); m != nil {
			cur.name = m[1]

			continue
		}

		if strings.Contains(line, ".value") {
			inVal = true
		} else if strings.Contains(line, ".help") {
			continue
		}

		if !inVal {
			continue
		}

		for _, m := range literal.FindAllStringSubmatch(line, -1) {
			s := strings.TrimSuffix(m[1], `\0`)
			if s != "" {
				cur.members = append(cur.members, s)
			}
		}
	}

	for _, g := range groups {
		if g.name == "" {
			return nil, errors.New("group without a name")
		}
	}

	if len(groups) == 0 {
		return nil, errors.New("no groups found")
	}

	return groups, nil
}

// evalCond evaluates the preprocessor conditions that occur in the tables.
func evalCond(line string) (bool, error) {
	switch {
	case strings.Contains(line, "s390"):
		return false, nil
	case strings.Contains(line, "__NR_statx"):
		return true, nil
	}

	return false, fmt.Errorf("unknown preprocessor condition %q", line)
}
