// Module bpfload is the eBPF loader of the ssh-shell workload test. It has a
// module of its own so that the library does not need golang.org/x/sys.
module github.com/tehmaze/bpf/seccomp/policy/testdata/ssh-shell/bpfload

go 1.26.0

require golang.org/x/sys v0.51.0
