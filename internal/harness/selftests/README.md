# selftests

This directory builds the Linux kernel's BPF verifier selftests into BPF
objects. A later phase loads those objects with this module's own ELF loader
and compares our verifier and interpreter against the expectations written in
the selftests (`__success`, `__failure`, `__msg` annotations) and against real
kernels.

## Why the corpus is not vendored

The selftests are part of the Linux kernel and are licensed GPL-2.0. This
module is MIT. Copying the sources or the compiled objects into the repository
would put GPL-2.0 material into an MIT tree. Instead the build script fetches
the sources at build time, compiles them, and leaves the result outside the
repository. Only `build.sh`, `build_testmod.sh`, the two Dockerfiles and this
file are committed. Do not commit the output directories.

## Building

```
sh internal/harness/selftests/build.sh OUTDIR
```

The only host requirement is Docker. The script builds the image described by
`Dockerfile` (base image pinned by digest, Debian packages pinned through a
snapshot.debian.org timestamp), then runs everything inside it. It works the
same on macOS and on GitHub's Ubuntu runners.

Inside the container the script:

1. Fetches Linux v7.3 (commit `c03c1a14507dfaf8b856c2608f9ac216021fc222`)
   with a shallow, blob-filtered, sparse git fetch of only the paths it needs,
   and checks the commit hash. The checkout is cached in `OUTDIR/src`, so
   reruns do not fetch again.
2. Installs libbpf's headers, including the generated `bpf_helper_defs.h`, with
   the libbpf Makefile (`install_headers`).
3. Generates `vmlinux.h` from the BTF of the Linux 7.3 kernel image pinned in
   `internal/harness/vmrun/kernels.txt` (ghcr.io/cilium/ci-kernels, linux/amd64). The
   image is read straight from the registry and checked against its digest.
   The kernel is unpacked with the kernel's own `scripts/extract-vmlinux` and
   dumped with `bpftool btf dump file ... format c`.
4. Compiles every `progs/verifier_*.c`, and the dynptr tests
   `progs/dynptr_success.c` and `progs/dynptr_fail.c`, separately with the flags of the
   default `test_progs` runner in the selftests Makefile: `-O2 --target=bpfel
   -mcpu=v3 -DENABLE_ATOMICS_TESTS -D__TARGET_ARCH_x86` and the rest of
   `BPF_CFLAGS` (v7.3 adds `-fms-extensions`, which `vmlinux.h` needs, and the
   `tools/include` and `libarena/include` include paths), plus clang's system
   include paths as `-idirafter`. A file that fails to compile is recorded and
   does not stop the run. The Debian clang 19.1.7 and bpftool 7.5.0 in the
   image are new enough for v7.3.

The output is reproducible: two runs give byte-identical objects. Debug info
uses a fixed path prefix, and nothing in the output carries a timestamp.

Environment overrides: `SELFTESTS_PLATFORM` (docker platform, default
`linux/amd64`), `SELFTESTS_KERNEL` (kernel series for vmlinux BTF, default
`7.3`), `SELFTESTS_KERNELS_TXT` and `SELFTESTS_JOBS`.

## Outputs

All paths are relative to `OUTDIR`.

| Path | Contents |
| --- | --- |
| `verifier_*.bpf.o`, `dynptr_*.bpf.o` | One BPF ELF object per source file that compiled. |
| `BUILD.txt` | Commit, clang version, image id, package versions and flags as `#` lines, then one line per source: `ok NAME` or `fail NAME REASON`. |
| `SOURCES.txt` | Upstream URL, tag, commit, fetched paths, vmlinux source image and a license note. |
| `src/` | Cached sparse checkout of the kernel sources. |
| `work/` | Generated headers (`work/include`), the vmlinux cache and per-file compiler logs (`work/logs`). |

Because `vmlinux.h` comes from the kernel image in `kernels.txt`, which is a
stable 7.3.y release, a stable change to a kfunc signature can make a file
fail against the v7.3 selftests. Such failures show up in `BUILD.txt`.

## Reading the corpus from Go

The Go package in this directory loads the objects with `internal/testelf`
and measures how far this module's verifier and interpreter agree with the
expectations in the selftests, without a kernel. It never copies anything from
the kernel sources: the tag semantics of `test_loader.c` are re-implemented
in `expect.go`.

```
sh internal/harness/selftests/build.sh /path/to/corpus
BPF_SELFTESTS_DIR=/path/to/corpus go test -run TestCorpus -v ./internal/harness/selftests/
```

`TestCorpus` skips unless `BPF_SELFTESTS_DIR` is set. It logs a summary and,
when `SELFTESTS_RESULTS` names a file, writes one JSON object per case to it
(see `Result`). Disagreements with the kernel are data and never fail the test;
it fails on a panic, on an internal error of the interpreter, and when a count
drops to zero.

`Load` returns a `Case` for every program that `test_loader` would run in
privileged mode on x86_64 and that testelf could load, and a `Skip`, with its
reason, for every other program function: a load error from testelf (`load`),
an `__arch_*` tag that excludes x86_64, `__auxiliary`, `__load_if_no_JITed`
(the JIT is assumed to be on), a program that asks for unprivileged mode only,
and tags that cannot be parsed. The unprivileged expectations are parsed and
inherited as `test_loader` does but are not evaluated.

`Evaluate` makes two comparisons per case. `ebpf.Validate` is compared with the
expected success or failure, giving agree-accept, agree-reject, false-accept
(expected in bulk: Validate is structural) and false-reject (a bug or a missing
feature). A second `Validate` with every helper ID registered shows what an
unregistered helper hides. A case that expects a return value is then run the
way `do_prog_test_run` does it, with a 64-byte zeroed packet; the interpreter
has no per-program-type context, so a fault through the context pointer is
reported as `needs-ctx`. Each disagreement carries a category and a detail.

## bpf_testmod

Some corpus programs call kfuncs that only the selftests' kernel module,
`bpf_testmod`, defines: 30 programs on 7.3. Without the module, loadcheck
marks them `extern-unresolved`. (One `struct_ops` program also needs the
module's ops type; loadcheck does not attach it, so it stays
`needs-attach-target`.) `build_testmod.sh` builds the module for the 7.x guest
kernels:

```
sh internal/harness/selftests/build_testmod.sh OUTDIR [SERIES...]
```

For each series (default: every 7.x line of `internal/harness/vmrun/kernels.txt`)
it runs in the image of `Dockerfile.testmod`, whose gcc is the one the
ci-kernels 7.x images were built with, and:

1. Downloads the kernel.org release that the series pins and checks it
   against kernel.org's `sha256sums.asc`.
2. Downloads the `vmlinuz` of the pinned ci-kernels image and checks it by
   digest.
3. Takes the image's configuration (`scripts/extract-ikconfig`) and runs
   `make modules_prepare`, with the image's own `vmlinux` as the base of the
   module's BTF.
4. Builds `bpf_testmod.ko` from that release's
   `tools/testing/selftests/bpf/test_kmods`. modpost lacks a `Module.symvers`
   and only warns; the kernel resolves the symbols when it loads the module.

The output is `OUTDIR/<release>/bpf_testmod.ko` and a `BUILD.txt` with the
versions, the vermagic and the module's sha256. The module is built only for
the 7.x kernels: a v7.3 `bpf_testmod` does not compile against older ones, and
upstream runs it only with the kernel it ships with.

In the guest, `TestSelftestCorpus` reads `BPF_TESTMOD_DIR`. When that
directory has modules for the running release, it inserts them and resolves
the kfuncs that vmlinux lacks from their BTF, passing the module's BTF in
`fd_array` as libbpf does.

## Make targets

From the repository root:

```
make corpus        # build.sh into $(SELFTESTS_CACHE), then stage the objects in build/selftests
make corpus-test   # BPF_SELFTESTS_DIR=build/selftests go test -run TestCorpus -v ./internal/harness/selftests/
make testmod       # build_testmod.sh into $(TESTMOD_CACHE), then stage the modules in build/testmod
make loadcheck-matrix BPF_TESTMOD=1   # also insert bpf_testmod in the 7.x guests
```

`SELFTESTS_CACHE` defaults to `~/.cache/bpf-selftests/v7.3` and holds the
whole `OUTDIR` described above (`src/` and `work/` included), so removing
`build/` does not force a refetch. `make corpus` copies only `*.bpf.o`,
`BUILD.txt` and `SOURCES.txt` to `build/selftests`, replacing what was there,
and `build/` is ignored by git. The loadcheck targets mount `build/selftests`
in the guest when it exists. `SELFTESTS_RESULTS=/abs/file make corpus-test`
writes the JSON lines. The loadcheck workflow builds and tests the corpus in CI.
`TESTMOD_CACHE` defaults to `~/.cache/bpf-testmod` and holds the kernel
sources and trees, about 1.5 GB per release.
