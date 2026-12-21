module github.com/tehmaze/bpf/support/tetragon/schematest

go 1.27.3

toolchain go1.27.5

replace github.com/tehmaze/bpf => ../../..

require (
	github.com/santhosh-tekuri/jsonschema/v6 v6.0.3
	github.com/tehmaze/bpf v0.0.0-00010101000000-000000000000
	go.yaml.in/yaml/v3 v3.0.6
)

require (
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/text v0.45.0 // indirect
)
