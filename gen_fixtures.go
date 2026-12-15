//go:build fixtures

package bpf

// Regenerate the root fixtures with
//
//	go generate -tags fixtures ./...
//
// Each directive is idempotent and byte-reproducible: afterwards
// "git status --porcelain testdata ebpf/testdata" must be empty.
//
// testdata/gen.sh needs tcpdump, text2pcap and python3. It must run before
// ebpf/gen_fixtures.go's generators, which read testdata/pcap.
//go:generate sh testdata/gen.sh
// testdata/ext/gen.sh needs docker (Linux libpcap), tcpdump and python3.
//go:generate sh testdata/ext/gen.sh
// testdata/seccomp/gen.sh needs docker (libseccomp built from source).
//go:generate sh testdata/seccomp/gen.sh
// testdata/asm/gen.sh needs docker (the kernel's bpf_asm built from source).
//go:generate sh testdata/asm/gen.sh
