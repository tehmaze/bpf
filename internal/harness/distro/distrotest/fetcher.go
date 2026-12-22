package distrotest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Repos maps the base URL of each fixture repository (with its trailing slash)
// to its directory under testdata/repo.
var Repos = map[string]string{
	"https://vault.almalinux.org/9.4/BaseOS/x86_64/os/":                 "almalinux-9.4-baseos",
	"https://vault.almalinux.org/9.4/AppStream/x86_64/os/":              "almalinux-9.4-appstream",
	"https://dl.rockylinux.org/vault/rocky/9.4/BaseOS/x86_64/os/":       "rocky-9.4-baseos",
	"https://dl.rockylinux.org/vault/rocky/9.4/AppStream/x86_64/os/":    "rocky-9.4-appstream",
	"https://mirror.stream.centos.org/9-stream/BaseOS/x86_64/os/":       "centos-stream-9-baseos",
	"https://mirror.stream.centos.org/9-stream/AppStream/x86_64/os/":    "centos-stream-9-appstream",
	"https://mirror.stream.centos.org/10-stream/BaseOS/x86_64/os/":      "centos-stream-10-baseos",
	"https://mirror.stream.centos.org/10-stream/AppStream/x86_64/os/":   "centos-stream-10-appstream",
	"https://yum.oracle.com/repo/OracleLinux/OL9/baseos/latest/x86_64/": "oracle-9-baseos",
	"https://yum.oracle.com/repo/OracleLinux/OL9/appstream/x86_64/":     "oracle-9-appstream",
	"https://yum.oracle.com/repo/OracleLinux/OL9/UEKR7/x86_64/":         "oracle-9-uekr7",
	"https://yum.oracle.com/repo/OracleLinux/OL9/UEKR8/x86_64/":         "oracle-9-uekr8",
	"https://yum.oracle.com/repo/OracleLinux/OL9/UEKR8/aarch64/":        "oracle-9-uekr8-aarch64",
}

// Fetcher serves the fixtures. The primary.xml files are stored decompressed
// and trimmed, so they are served as they are (pair the fetcher with a
// [distro.Decompress] that passes them through, see [Identity]) and their
// hash, which is the real file's, is not checked; repomd.xml is the real file
// and is checked against the hash a caller expects, as the command does.
type Fetcher struct {
	// Testdata is the path of internal/harness/distro/testdata.
	Testdata string

	mu    sync.Mutex
	calls []Call
}

// Call is one request a Fetcher served.
type Call struct {
	URL, SHA256 string
}

// Calls returns the requests so far.
func (f *Fetcher) Calls() []Call {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Call(nil), f.calls...)
}

// Fetch implements [distro.Fetcher].
func (f *Fetcher) Fetch(_ context.Context, url, want string) (io.ReadCloser, error) {
	f.mu.Lock()
	f.calls = append(f.calls, Call{url, want})
	f.mu.Unlock()
	for base, dir := range Repos {
		rest, ok := strings.CutPrefix(url, base)
		if !ok {
			continue
		}
		file := rest
		switch {
		case rest == "repodata/repomd.xml":
			file = "repomd.xml"
		case strings.Contains(rest, "primary.xml"):
			file = "primary.xml"
		}
		raw, err := os.ReadFile(filepath.Join(f.Testdata, "repo", dir, file))
		if err != nil {
			return nil, fmt.Errorf("distrotest: %s: %w", url, err)
		}
		if file == "repomd.xml" && want != "" {
			s := sha256.Sum256(raw)
			if got := hex.EncodeToString(s[:]); got != want {
				return nil, fmt.Errorf("GET %s: sha256 is %s, expected %s", url, got, want)
			}
		}
		return io.NopCloser(bytes.NewReader(raw)), nil
	}
	return nil, fmt.Errorf("distrotest: no fixture for %s", url)
}

// Identity is a Decompress that returns its input: the fixtures' primary.xml
// files are stored decompressed.
func Identity(format string, r io.Reader) (io.Reader, error) {
	if format == "gzip" || format == "zstd" || format == "xz" || format == "" {
		return r, nil
	}
	return nil, fmt.Errorf("distrotest: unexpected index format %q", format)
}
