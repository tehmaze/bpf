// Module oracle generates the containers-common golden files. It is a
// separate module so that containers-common and libseccomp-golang are not
// dependencies of github.com/tehmaze/bpf.
module oracle.invalid/containers

go 1.27.3

require (
	github.com/opencontainers/runtime-spec v1.3.0
	go.podman.io/common v0.70.0
)

require (
	github.com/seccomp/libseccomp-golang v0.12.0 // indirect
	golang.org/x/sys v0.49.0 // indirect
)
