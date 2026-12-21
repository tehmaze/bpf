module github.com/tehmaze/bpf/tetragon/schematest

go 1.27.3

toolchain go1.27.5

replace github.com/tehmaze/bpf => ../..

replace github.com/tehmaze/bpf/tetragon => ..

require (
	github.com/santhosh-tekuri/jsonschema/v6 v6.0.3
	github.com/tehmaze/bpf/tetragon v0.0.0
	go.yaml.in/yaml/v3 v3.0.6
)

require (
	github.com/tehmaze/bpf v0.2.1-0.20261221184205-d9e8fe5ccdf0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/text v0.45.0 // indirect
)
