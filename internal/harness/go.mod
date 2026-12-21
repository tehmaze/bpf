// Module harness is the test tooling of github.com/tehmaze/bpf: the loadcheck
// harness that loads programs into real kernels, the VM runner, the distro
// kernel fetchers and the profile tools. It also pins the developer tools
// (govulncheck, benchstat) that both Makefiles run with go tool. It is
// internal to this repository: it is not released or tagged, and it builds
// against the checkout.
module github.com/tehmaze/bpf/internal/harness

go 1.26.0

toolchain go1.27.5

require (
	github.com/klauspost/compress v1.21.0
	github.com/tehmaze/bpf v0.2.1-0.20261221171419-db180e858de9
	github.com/tehmaze/bpf/tetragon v0.0.0
	github.com/ulikunitz/xz v0.5.18
	go.yaml.in/yaml/v3 v3.0.6
	golang.org/x/sys v0.51.0
)

require (
	github.com/aclements/go-moremath v0.0.0-20210112150236-f10218a38794 // indirect
	golang.org/x/mod v0.44.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/perf v0.0.0-20261209194708-331cfee220ce // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/telemetry v0.0.0-20261209163622-71384a4e5764 // indirect
	golang.org/x/tools v0.54.0 // indirect
	golang.org/x/vuln v1.11.0 // indirect
)

replace github.com/tehmaze/bpf => ../..

replace github.com/tehmaze/bpf/tetragon => ../../tetragon

tool (
	golang.org/x/perf/cmd/benchstat
	golang.org/x/vuln/cmd/govulncheck
)
