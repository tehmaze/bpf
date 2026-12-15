//go:build fixtures

package cbpf

// Regenerate the classic BPF fixtures with
//
//	go generate -tags fixtures ./...
//
// run from the module root; see ../gen_fixtures.go. go:generate runs in this
// directory, so the paths below are relative to cbpf/.
//
// testdata/gen.sh builds testdata/filters and testdata/golden from the
// captures in ../testdata/pcap, which the root generator writes first. It
// needs tcpdump. testdata/ext needs docker (Linux libpcap), tcpdump and
// python3. testdata/asm needs docker (the kernel's bpf_asm built from source).
//go:generate sh testdata/gen.sh
//go:generate sh testdata/ext/gen.sh
//go:generate sh testdata/asm/gen.sh
