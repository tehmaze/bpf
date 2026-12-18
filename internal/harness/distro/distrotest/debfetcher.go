package distrotest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
)

// DebFetcher serves the deb-family fixtures: testdata/debian and
// testdata/ubuntu, recorded by their fetch.sh (see testdata/SOURCES.md). It
// answers
//
//   - Launchpad's getPublishedBinaries from lp/<series>.<package>.json,
//     applying the version filter the query carries, and binaryFileUrls from
//     lp/pub-<id>.json;
//   - launchpad.net's +files/<file> from ubuntu/pool;
//   - every other URL through the index.txt of the two directories: the
//     snapshot.debian.org mr API and archive, and snapshot.ubuntu.com.
//
// Packages indexes and Release files are stored trimmed and decompressed (pair
// the fetcher with [Identity]); only whole real files, the .deb packages, are
// checked against the hash a caller expects.
type DebFetcher struct {
	// Testdata is the path of internal/harness/distro/testdata.
	Testdata string

	once  sync.Once
	index map[string]string
	err   error

	mu    sync.Mutex
	calls []Call
}

// Calls returns the requests so far.
func (f *DebFetcher) Calls() []Call {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Call(nil), f.calls...)
}

func (f *DebFetcher) load() {
	f.index = map[string]string{}
	for _, dir := range []string{"debian", "ubuntu"} {
		raw, err := os.ReadFile(filepath.Join(f.Testdata, dir, "index.txt"))
		if err != nil {
			f.err = err
			return
		}
		for _, line := range strings.Split(string(raw), "\n") {
			u, file, ok := strings.Cut(line, "\t")
			if ok {
				f.index[u] = filepath.Join(f.Testdata, dir, file)
			}
		}
	}
}

const (
	lpAPI   = "https://api.launchpad.net/devel/ubuntu/+archive/primary"
	lpFiles = "https://launchpad.net/ubuntu/+archive/primary/+files/"
)

// Fetch implements [distro.Fetcher].
func (f *DebFetcher) Fetch(_ context.Context, u, want string) (io.ReadCloser, error) {
	f.mu.Lock()
	f.calls = append(f.calls, Call{u, want})
	f.mu.Unlock()
	f.once.Do(f.load)
	if f.err != nil {
		return nil, f.err
	}
	var (
		raw  []byte
		err  error
		real bool
	)
	switch {
	case strings.HasPrefix(u, lpAPI+"?"):
		raw, err = f.published(u)
	case strings.HasPrefix(u, lpAPI+"/+binarypub/"):
		id, _, _ := strings.Cut(path.Base(strings.SplitN(u, "?", 2)[0]), "?")
		raw, err = os.ReadFile(filepath.Join(f.Testdata, "ubuntu", "lp", "pub-"+id+".json"))
	case strings.HasPrefix(u, lpFiles):
		raw, err = os.ReadFile(filepath.Join(f.Testdata, "ubuntu", "pool", strings.TrimPrefix(u, lpFiles)))
		real = true
	default:
		file, ok := f.index[u]
		if !ok {
			return nil, fmt.Errorf("distrotest: no fixture for %s", u)
		}
		raw, err = os.ReadFile(file)
		real = strings.HasSuffix(file, ".deb")
	}
	if err != nil {
		return nil, fmt.Errorf("distrotest: %s: %w", u, err)
	}
	if real && want != "" {
		s := sha256.Sum256(raw)
		if got := hex.EncodeToString(s[:]); got != want {
			return nil, fmt.Errorf("GET %s: sha256 is %s, expected %s", u, got, want)
		}
	}
	return io.NopCloser(bytes.NewReader(raw)), nil
}

// published answers a getPublishedBinaries query from the recorded entries.
func (f *DebFetcher) published(u string) ([]byte, error) {
	parsed, err := url.Parse(u)
	if err != nil {
		return nil, err
	}
	q := parsed.Query()
	if q.Get("ws.op") != "getPublishedBinaries" {
		return nil, fmt.Errorf("unsupported operation %q", q.Get("ws.op"))
	}
	series := path.Base(strings.TrimSuffix(q.Get("distro_arch_series"), "/amd64"))
	raw, err := os.ReadFile(filepath.Join(f.Testdata, "ubuntu", "lp", series+"."+q.Get("binary_name")+".json"))
	if err != nil {
		return nil, err
	}
	var all struct {
		Entries []map[string]any `json:"entries"`
	}
	if err := json.Unmarshal(raw, &all); err != nil {
		return nil, err
	}
	out := struct {
		Entries []map[string]any `json:"entries"`
	}{Entries: []map[string]any{}}
	for _, e := range all.Entries {
		if v := q.Get("version"); v != "" && e["binary_package_version"] != v {
			continue
		}
		out.Entries = append(out.Entries, e)
	}
	return json.Marshal(out)
}
