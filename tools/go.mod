// Module tools pins the developer tools used by the Makefile and CI, so
// they do not appear in the library's own go.mod.
module github.com/tehmaze/bpf/tools

go 1.27.3

toolchain go1.27.5

tool (
	golang.org/x/perf/cmd/benchstat
	golang.org/x/vuln/cmd/govulncheck
)

require (
	github.com/klauspost/compress v1.21.0
	github.com/tehmaze/bpf v0.0.0
	github.com/ulikunitz/xz v0.5.18
)

require (
	github.com/aclements/go-moremath v0.0.0-20210112150236-f10218a38794 // indirect
	golang.org/x/mod v0.44.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/perf v0.0.0-20261209194708-331cfee220ce // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/telemetry v0.0.0-20261209163622-71384a4e5764 // indirect
	golang.org/x/tools v0.54.0 // indirect
	golang.org/x/vuln v1.11.0 // indirect
)

replace github.com/tehmaze/bpf => ../
