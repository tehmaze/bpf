package symbols

import (
	"bytes"
	"compress/gzip"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"
)

// Profile is what a lint needs to know about one recorded kernel.
type Profile struct {
	// Name matches the features profile name, such as "mainline-6.12".
	Name string `json:"name"`

	// Arch is the kernel architecture, such as "x86_64" or "arm64".
	Arch string `json:"arch"`

	// Release is the kernel release string, such as "6.12.121".
	Release string `json:"release"`

	// Functions are the symbols a kprobe can attach to
	// (available_filter_functions), sorted and without duplicates.
	Functions []string `json:"functions"`

	// Tracepoints are the "subsystem:event" names (available_events), sorted
	// and without duplicates.
	Tracepoints []string `json:"tracepoints"`

	// ErrorInjection are the functions on the error-injection list, which
	// the Override action can target, sorted and without duplicates.
	ErrorInjection []string `json:"error_injection"`
}

// HasFunction reports whether a kprobe can attach to the function.
func (p *Profile) HasFunction(name string) bool { return has(p.Functions, name) }

// HasTracepoint reports whether the kernel has the tracepoint.
func (p *Profile) HasTracepoint(subsys, event string) bool {
	return has(p.Tracepoints, subsys+":"+event)
}

// CanOverride reports whether the function is on the error-injection list.
func (p *Profile) CanOverride(fn string) bool { return has(p.ErrorInjection, fn) }

func has(sorted []string, s string) bool {
	_, ok := slices.BinarySearch(sorted, s)

	return ok
}

// normalize sorts and deduplicates the lists, in a copy.
func (p *Profile) normalize() *Profile {
	q := *p
	q.Functions = sortedSet(p.Functions)
	q.Tracepoints = sortedSet(p.Tracepoints)
	q.ErrorInjection = sortedSet(p.ErrorInjection)

	return &q
}

func sortedSet(in []string) []string {
	out := slices.Clone(in)
	if out == nil {
		out = []string{}
	}

	slices.Sort(out)

	return slices.Compact(out)
}

// WriteProfile writes p as a gzip-compressed JSON document. The lists are
// sorted and deduplicated first and the gzip header carries no name or time,
// so equal profiles give equal bytes.
func WriteProfile(w io.Writer, p *Profile) error {
	data, err := json.Marshal(p.normalize())
	if err != nil {
		return err
	}

	data = append(data, '\n')

	zw, err := gzip.NewWriterLevel(w, gzip.BestCompression)
	if err != nil {
		return err
	}

	if _, err := zw.Write(data); err != nil {
		return err
	}

	return zw.Close()
}

// ReadProfile reads a profile written by [WriteProfile]. The lists are sorted
// and deduplicated, so lookups work on a hand-edited file too.
func ReadProfile(r io.Reader) (*Profile, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("tetragonkern: profile: %w", err)
	}

	defer func() { _ = zr.Close() }()

	var p Profile

	dec := json.NewDecoder(zr)
	dec.DisallowUnknownFields()

	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("tetragonkern: profile: %w", err)
	}

	if _, err := io.Copy(io.Discard, zr); err != nil {
		return nil, fmt.Errorf("tetragonkern: profile: %w", err)
	}

	return p.normalize(), nil
}

// profileFS holds the recorded profiles. The directory also holds a README so
// that the embed pattern is valid before any profile is recorded.
//
//go:embed profiles
var profileFS embed.FS

const profileSuffix = ".json.gz"

// Profiles returns the names of the embedded profiles, sorted.
func Profiles() []string {
	ents, err := fs.ReadDir(profileFS, "profiles")
	if err != nil {
		return nil
	}

	var names []string

	for _, e := range ents {
		if n, ok := strings.CutSuffix(e.Name(), profileSuffix); ok && !e.IsDir() {
			names = append(names, n)
		}
	}

	slices.Sort(names)

	return names
}

// ErrUnknownProfile is wrapped by the error [Load] returns for a name that is
// not embedded.
var ErrUnknownProfile = errors.New("unknown kernel profile")

// Load returns the embedded profile with the given name.
func Load(name string) (*Profile, error) {
	if name == "" || strings.ContainsAny(name, "/\\") {
		return nil, fmt.Errorf("%w %q (recorded: %s)", ErrUnknownProfile, name, recorded())
	}

	raw, err := profileFS.ReadFile("profiles/" + name + profileSuffix)
	if err != nil {
		return nil, fmt.Errorf("%w %q (recorded: %s)", ErrUnknownProfile, name, recorded())
	}

	return ReadProfile(bytes.NewReader(raw))
}

func recorded() string {
	if names := Profiles(); len(names) > 0 {
		return strings.Join(names, ", ")
	}

	return "none"
}
