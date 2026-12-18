// Module harness is the test tooling of github.com/tehmaze/bpf: the loadcheck
// harness that loads programs into real kernels, the VM runner, the distro
// kernel fetchers and the profile tools. It is internal to this repository:
// it is not released or tagged, and it builds against the checkout.
module github.com/tehmaze/bpf/internal/harness

go 1.26.0

toolchain go1.27.5

require (
	github.com/klauspost/compress v1.21.0
	github.com/tehmaze/bpf v0.0.0
	github.com/ulikunitz/xz v0.5.18
	go.yaml.in/yaml/v3 v3.0.6
	golang.org/x/sys v0.51.0
)

require golang.org/x/net v0.65.0 // indirect

replace github.com/tehmaze/bpf => ../..
