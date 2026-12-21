// Module github.com/tehmaze/bpf/seccomp/policy/testdata keeps test data out of the module download.
// The scall helper imports the library, which it gets from this checkout.
module github.com/tehmaze/bpf/seccomp/policy/testdata

go 1.26.0

require github.com/tehmaze/bpf v0.0.0

require golang.org/x/net v0.65.0 // indirect

replace github.com/tehmaze/bpf => ../../..
