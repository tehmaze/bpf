//go:build fixtures

package bpf

// Regenerate the root fixtures with
//
//	go generate -tags fixtures ./...
//
// Each directive is idempotent and byte-reproducible: afterwards
// "git status --porcelain testdata ebpf/testdata" must be empty.
//
// testdata/gen.sh writes the libpcap captures in testdata/pcap. It needs
// text2pcap and python3. It must run first: the classic (cbpf/gen_fixtures.go)
// and eBPF (ebpf/gen_fixtures.go) generators read those captures. go generate
// visits the root package before the others, so this directive comes first.
//go:generate sh testdata/gen.sh
