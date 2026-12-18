package main

import "github.com/tehmaze/bpf/internal/harness/distro"

// The deb family: Debian through snapshot.debian.org, Ubuntu through
// Launchpad. Both unpack the same package format; xz and zstd come from this
// command's decompress.
func init() {
	register(family{
		sources: []string{"debian", "launchpad"},
		resolver: func(source string, f fetcher, dec distro.Decompress) (distro.Resolver, error) {
			if source == "debian" {
				return distro.NewDebianResolver(f, dec), nil
			}
			return distro.NewUbuntuResolver(f, dec), nil
		},
		extractor: distro.DebExtractor{},
	})
}
