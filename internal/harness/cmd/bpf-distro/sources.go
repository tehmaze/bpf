package main

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/tehmaze/bpf/internal/harness/distro"
)

// fetcher is the transport the commands use: [distro.Fetcher] is the whole of
// it.
type fetcher = distro.Fetcher

// family is a group of sources that share a package format. The RPM family
// registers itself here; the deb family adds its own file with an init that
// calls register.
type family struct {
	// sources are the manifest source names the family handles.
	sources []string

	// resolver builds the resolver for one of the sources.
	resolver func(source string, f fetcher, dec distro.Decompress) (distro.Resolver, error)

	// extractor unpacks the family's kernel packages.
	extractor distro.Extractor
}

var families []family

func register(f family) { families = append(families, f) }

func findFamily(source string) (family, error) {
	var have []string
	for _, f := range families {
		for _, s := range f.sources {
			if s == source {
				return f, nil
			}
		}
		have = append(have, f.sources...)
	}
	sort.Strings(have)
	return family{}, fmt.Errorf("unknown source %q (have %s)", source, strings.Join(have, ", "))
}

func resolverFor(source string, f fetcher) (distro.Resolver, error) {
	fam, err := findFamily(source)
	if err != nil {
		return nil, err
	}
	return fam.resolver(source, f, decompress)
}

func extractorFor(source string) (distro.Extractor, error) {
	fam, err := findFamily(source)
	if err != nil {
		return nil, err
	}
	return fam.extractor, nil
}

// extract unpacks the packages of a profile through the cache and merges them
// into one kernel.
func extract(ctx context.Context, f fetcher, entries []distro.Entry) (*distro.Kernel, error) {
	var out *distro.Kernel
	for _, e := range entries {
		x, err := extractorFor(e.Source)
		if err != nil {
			return nil, err
		}
		rc, err := f.Fetch(ctx, e.URL, e.SHA256)
		if err != nil {
			return nil, err
		}
		k, err := extractOne(x, e, rc)
		if err != nil {
			return nil, err
		}
		if out == nil {
			out = k
			continue
		}
		if k.Release != "" && out.Release != "" && k.Release != out.Release {
			return nil, fmt.Errorf("%s: packages disagree on the release: %s and %s", e.Profile, out.Release, k.Release)
		}
		out.Merge(k)
	}
	if out == nil || out.Image == nil {
		return nil, fmt.Errorf("no kernel image in the packages of the profile")
	}
	return out, nil
}

func extractOne(x distro.Extractor, e distro.Entry, rc io.ReadCloser) (*distro.Kernel, error) {
	defer func() { _ = rc.Close() }()
	return x.Extract(e, rc, decompress)
}
