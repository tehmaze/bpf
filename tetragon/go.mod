// Module tetragon reads Tetragon TracingPolicy resources, evaluates events
// against them, explains the verdicts and measures coverage. It is a module
// of its own, so the core library carries no YAML or Tetragon dependencies.
module github.com/tehmaze/bpf/tetragon

go 1.26.0

toolchain go1.27.5

require (
	github.com/tehmaze/bpf v0.2.1-0.20261221184205-d9e8fe5ccdf0
	go.yaml.in/yaml/v3 v3.0.6
)

require golang.org/x/net v0.65.0 // indirect

replace github.com/tehmaze/bpf => ..
