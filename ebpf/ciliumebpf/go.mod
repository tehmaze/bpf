module github.com/tehmaze/bpf/ebpf/ciliumebpf

go 1.26.0

toolchain go1.27.5

require (
	github.com/cilium/ebpf v0.22.0
	github.com/tehmaze/bpf v0.2.1-0.20261221171419-db180e858de9
)

require golang.org/x/sys v0.51.0 // indirect

replace github.com/tehmaze/bpf => ../..
