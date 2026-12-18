// Module oracle runs OCI runtimes on the profiles of ../profiles and dumps
// the seccomp filters they install. It is a separate module so that its
// dependencies stay out of github.com/tehmaze/bpf.
module oracle.invalid/runtimes

go 1.27.3

require golang.org/x/sys v0.51.0
