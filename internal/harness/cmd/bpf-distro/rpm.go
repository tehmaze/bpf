package main

import "github.com/tehmaze/bpf/internal/harness/distro"

func init() {
	register(family{
		sources: distro.RPMSources(),
		resolver: func(source string, f fetcher, dec distro.Decompress) (distro.Resolver, error) {
			return distro.NewRPMResolver(source, f, dec)
		},
		extractor: distro.RPMExtractor{},
	})
}
