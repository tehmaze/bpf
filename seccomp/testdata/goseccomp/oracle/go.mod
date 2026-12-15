// Module oracle generates the go-seccomp-bpf golden files. It is a separate
// module so that go-seccomp-bpf and go-ucfg are not dependencies of
// github.com/tehmaze/bpf.
module oracle.invalid/goseccomp

go 1.27.3

require (
	github.com/elastic/go-seccomp-bpf v1.6.0
	github.com/elastic/go-ucfg v0.8.8
	golang.org/x/net v0.65.0
)

require (
	golang.org/x/sys v0.51.0 // indirect
	gopkg.in/yaml.v2 v2.4.0 // indirect
)
