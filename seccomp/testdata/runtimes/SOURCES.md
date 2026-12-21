# OCI runtime goldens

`TestRuntimesOracle` (in `seccomp/runtimes_oracle_test.go`) checks that runc
and crun install the same filter for a `MarshalOCI` profile as our compiler
makes of that profile. This directory holds the inputs and the filters the
runtimes installed.

- `profiles/*.json`: `MarshalOCI` output for the OCI profiles of the
  libseccomp corpus (`../libseccomp/*.oci.json`), containers-common's
  conversions (`../containers/*.oci.json`), Docker's default profile
  (`../docker-default.json`, read with `ParseDocker` and Docker's default
  capabilities) and `overlapPolicy`, whose rules with different actions
  overlap and which `MarshalOCI` rewrites. containers-common's own profile
  is missing: `MarshalOCI` refuses it, because writing its overlapping
  socket rules exactly takes hundreds of entries. `TestRuntimesProfiles`
  fails when `MarshalOCI` no longer writes them byte for byte; `go test ./seccomp -run TestRuntimesProfiles
  -update-runtimes` rewrites them, and then the oracle has to run again.
- `aarch64/` and `x86_64/`: for each profile and runtime, the filters the
  runtime installed (`<profile>.<runtime>.filters`, the format of the systemd
  oracle's `oraclectl dump`), and `INFO` with the image, kernel and runtime
  versions of the run. A profile named for one architecture (`.amd64.`,
  `.arm64.`) runs only on that one.

`oracle/gen.sh` makes them. It downloads the runtimes and checks their
SHA-256, builds `oracle/` (its own module) and runs it in a privileged
container. The oracle writes an OCI bundle for each profile and runs
`runc run` or `crun run` under ptrace. When a thread of the runtime returns
from the `seccomp()` call that installs the filter, the oracle reads the
filter with `PTRACE_SECCOMP_GET_FILTER` and kills the container. Nothing runs
under the filter. Run it on an arm64 and on an amd64 Docker host; emulation
gives wrong filters or none, because a filter checks the architecture of the
real system calls.

## Pins

| What | Version | Source | SHA-256 |
|---|---|---|---|
| runc, arm64 | 1.6.1 (libseccomp 2.6.2, statically linked) | `https://github.com/opencontainers/runc/releases/download/v1.6.1/runc.arm64` | `ee5749fa3e7478e8579c4c74db8d83f1a3636ce89f9527a83b573b468ab6eca5` |
| runc, amd64 | 1.6.1 (libseccomp 2.6.2, statically linked) | `https://github.com/opencontainers/runc/releases/download/v1.6.1/runc.amd64` | `6365b6142b042ad76e8bee7e9d2e55713f6ff67e7a764590257fc70b1a63fac8` |
| crun, arm64 | 1.32 (libseccomp 2.6.1, statically linked) | `https://github.com/containers/crun/releases/download/1.32/crun-1.32-linux-arm64` | `728faf5ff2bea4c2c87f9e34f4b885f7b73325dd2670651df6711348d6f05a74` |
| crun, amd64 | 1.32 (libseccomp 2.6.1, statically linked) | `https://github.com/containers/crun/releases/download/1.32/crun-1.32-linux-amd64` | `5774caf8c8829ddd80581b8cb43b49ead741bc07d647c80b857d66674764bae7` |
| image | debian:trixie-slim | `docker.io/library/debian` | index `8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0` |

Both runtimes are the projects' own static release builds. runc prints the
libseccomp it links. crun does not: its static build links libseccomp 2.6.1,
the version in the nixpkgs revision that `flake.lock` pins at tag 1.32. The
image only provides a shell; the runtimes and the oracle come from the host.

runc is Apache-2.0. crun is GPL-2.0-or-later and is only run as a binary; none
of its code is in this repository.

## Runs

| Machine | Kernel | Date |
|---|---|---|
| aarch64 | 7.0.14-linuxkit | 2026-12-18 |
| x86_64 | 6.12.122+deb13-amd64 | 2026-12-18 |

## Models and known differences

The test compares each runtime's filter with a model built from our
compiler, using `Equivalent`. Two runtime behaviours are part of the model:

- libseccomp always adds the native architecture to the filter, so the
  model adds it to the profile's architectures.
- runc puts an `-ENOSYS` stub in front of libseccomp's filter (the port in
  `runc_ref_test.go`). It sizes the stub with libseccomp's syscall numbers,
  and libseccomp numbers the i386 socketcall and ipc sub-calls with negative
  pseudo numbers. On i386 runc therefore fails every direct call above the
  largest other number the profile names, such as `socket` (359), with
  `ENOSYS`. runc builds the stub from a Go map, so the order of its
  architecture tests, and the bytes of the goldens, change from run to run.

The differences that remain are listed in `rtDifferences` with their reason.
The test masks the listed system calls and checks that the rest is
equivalent. It also fails when a listed difference has gone away.

- crun's libseccomp 2.6.1 does not reload the accumulator when its filter
  falls back from a test of one argument to a test of another
  ([GHSA-35x7-vh54-jvqf](https://github.com/seccomp/libseccomp/security/advisories/GHSA-35x7-vh54-jvqf),
  fixed in 2.6.2). For `overlap` it never reaches the ERRNO(22) entry of
  `socket(16, _, 9)`. runc links 2.6.2 and does reach it.
- Docker's default profile allows `setxattrat`, `getxattrat`, `listxattrat`
  and `removexattrat` (463 to 466). libseccomp 2.6.2 knows them and our
  syscall tables do not.
