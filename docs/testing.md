# Testing

This page covers the oracles behind the unit tests, the harness that loads the
library's output into real kernels, the kernel's verifier selftests, and how
to regenerate every fixture.

## Oracles

Most tests compare the library with an independent implementation, called an
oracle here. All fixtures are committed, so `go test ./...` needs none of the
tools that produced them. The counts are the number of subtests that run under
`go test -v ./...`.

| Area | Oracle | Count |
|---|---|---|
| cBPF filters | libpcap 1.10.1 / tcpdump 4.99.1 `-dd` bytecode, with the matching frames reported by tcpdump itself over hand-written pcaps | 20 filters x 6 captures = 120 subtests, 44 frames (`TestFixtures`) |
| cBPF extension bytecode | Linux libpcap 1.10.3 (Debian bookworm) compiled on live handles so it emits `SKF_AD_*` loads; VLAN filters checked against tcpdump matches on tagged frames, run both through metadata and through the in-band fallback | 19 programs, 10 with tcpdump goldens over 16 frames (`TestExtVLANOracle`); the rest are semantic vectors derived from kernel behaviour |
| cBPF ancillary loads and negative offsets | programs written for this repository from the documented semantics of the Linux socket filter: every `SKF_AD_*` load, netlink attribute search, payload offset, `SKF_LL_OFF` and `SKF_NET_OFF` loads, and the checker's rejections; the VLAN and protocol loads are also checked against libpcap output in the rows above | 31 cases, each run at one or more packet lengths (`TestAncillaryPrograms`) |
| seccomp VM | filters exported by libseccomp 2.5.5 (`seccomp_export_bpf`); verdicts from libseccomp's own simulator `scmp_bpf_sim` | 10 policies, 8932 cases (`TestSeccompFixtures`) |
| seccomp compiler and decompiler | the same policies as OCI JSON, written by the generator from the rules it gives libseccomp; `ParseOCI` → `Compile`/`Evaluate`, and `Decompile` of libseccomp's bytecode → `Compile`/`Evaluate`, must match every `scmp_bpf_sim` verdict | 10 policies, 8932 cases each (`TestLibseccompOCI`, `TestLibseccompDecompile`) |
| seccomp syscall tables | libseccomp 2.5.5's resolver, name by name, on all six architectures; any number mismatch fails | 2182 names (`TestLibseccompCrossCheck`) |
| eBPF codec | `llvm-objdump -d --print-imm-hex` text for clang-compiled objects: little and big endian, CPU v1 to v4 | 94 section pairs (`TestClangFixtures`) |
| eBPF interpreter, conformance | the `bpf_conformance` suite, vendored from https://github.com/Alan-Jowett/bpf_conformance at commit `698e379525f44cf422bc1dbd43efe8495a76ab87` | 313 cases (`TestConformance`) |
| eBPF interpreter, compiler output | clang-compiled programs (fib, crc32, insertion sort, popcount, call chain, signed arithmetic; CPU v1 to v4) against the same C source built and run natively under ASan and UBSan | 6 programs, 94 input vectors, 4 CPU levels = 376 subtests (`TestCompute`) |
| eBPF maps, helpers, tail calls | three clang-built programs over the same pcaps; expected final map contents extracted independently with tshark | 24 subtests (`TestXDPFixtures`) |

There are also fuzz tests (`fuzz_test.go`, `fuzz_ext_test.go` and the fuzz
tests in `ebpf`) and benchmarks (`bench_test.go`).

The fixtures live in directories with their own `go.mod` file, so Go leaves
them out of the module that users download. In a checkout of this repository
a missing fixture fails its test. In a module download, where the fixtures
were never present, the packages that read them skip their tests
(`internal/testenv`). A test in the harness module fails on any file under a
`testdata` directory that would end up in the download, so a new fixture
directory needs a `go.mod` of its own.

### Provenance

- All packets are hand-written hexdumps (documentation addresses, zero
  checksums); none was captured from live traffic. See `testdata/SOURCES.md`.
- The `bpf_conformance` files are copied unmodified under the MIT license of
  that repository (`ebpf/testdata/conformance/LICENSE`); individual files carry
  their own SPDX headers (Apache-2.0 for those inherited from uBPF, MIT for
  Microsoft additions). `ebpf/testdata/conformance/SOURCES.md` has the
  details.
- `scmp_bpf_sim` cannot print `USER_NOTIF`, so no fixture covers that action.
- No kernel test program is copied or transcribed into the tests. The
  classic ancillary cases and the newer eBPF instruction tests
  (`ebpf/newinsn_test.go`) are original programs; see `docs/provenance.md`
  for what in the repository derives from kernel sources and under which
  licence.
- `ebpf/testdata/clang/README.md` lists the clang combinations that were
  skipped because clang rejects them (`sdiv` before v4, 32-bit atomics before
  v3) and the instructions clang never emits (`gotol`, kfunc calls, pseudo
  LD_IMM64 sources, JMP32 movsx), which are covered by table tests instead.

## Checking against real kernels

The unit tests compare this library with other implementations.
`bpf-loadcheck` compares it with Linux itself: it boots a pinned kernel in
qemu, runs the `loadcheck` test binary as root inside it, and collects what
that kernel did with the programs the library produced (see `internal/harness/loadcheck`).

The harness is a Go module of its own, `internal/harness`, which is not part of
the library download and is never released. Its targets are in
`internal/harness/Makefile`; run them with `make -C internal/harness`.

```
make -C internal/harness loadcheck KERNEL=6.1   # one kernel
make -C internal/harness loadcheck-matrix       # every pinned kernel, then the matrix
go run -C internal/harness ./cmd/bpf-loadcheck list
```

or by hand:

```
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -C internal/harness -c -o "$PWD/loadcheck.test" ./loadcheck
bpf-loadcheck run -kernel 6.1 -kernel 5.4 -test-binary loadcheck.test -out results \
    -data cbpf/testdata -data seccomp/testdata/libseccomp -data seccomp/testdata/kernel -data internal/harness/loadcheck/testdata/logs \
    -workdir /src/internal/harness/loadcheck -env LOADCHECK_ROOT=/src -- -test.v -test.short
bpf-loadcheck matrix -results results
```

The tests read fixtures from the repository, so `-data` copies directories
into the guest (a relative path lands at `/src/<path>`) and `-workdir` and
`-env` say where to run and where the module root is.

`run` writes `<series>.jsonl` (the results the test binary wrote to
`$LOADCHECK_RESULTS`), `<series>.console.log` and `<series>.json` (a summary:
guest kernel release, accelerator, boot time, exit status) per kernel. `matrix`
turns those into a table with one row per check and one column per kernel, and
flags every check whose observed behaviour disagrees with its predicted
`since`: a check is consistent if it loads on every kernel at or above `since`
and is rejected on every kernel below it. Skipped checks (no privileges) are
ignored. Checks without a prediction that behave the same on every kernel are
summarised in one line (`-all` lists them). `matrix` exits non-zero on a
disagreement or a failed test binary; `-fail-disagreements=false` and
`-fail-tests=false` relax that.

`-dump-logs dir` asks the guest to record the verifier logs the tests see
(it sets `LOADCHECK_DUMP_LOGS` and copies that directory back to
`dir/<series>/`), for replacing hand-written log samples with recordings.
`matrix` also prints, per feature with a predicted `since`, the bracket
`(absent on, present on]` that the pinned kernels observed.

### Kernels

Images come from [cilium's ci-kernels](https://github.com/cilium/ci-kernels)
(`ghcr.io/cilium/ci-kernels`, the kernels cilium/ebpf tests with, built with
virtio and BPF in). They are pinned by index digest in
`internal/harness/vmrun/kernels.txt`: 4.19, 5.4, 5.10, 5.15, 6.1, 6.6, 6.12, 6.18,
6.19, 7.0, 7.1, 7.2, 7.3 and 7.4. `make -C internal/harness loadcheck-refresh` re-resolves the newest
patch release of each series and rewrites the file. The weekly
`.github/workflows/since-refresh.yml` does the same and keeps the since tables
current as well. It appends each new mainline release to
`internal/since/testdata/tags.txt`, derives the tables again with
`internal/since/gen.sh`, and pins the release once ci-kernels has an image for
it. A profile lists only what its kernel lacks, so when the tables change, the
workflow probes every distro and mainline profile again; when only pins move,
it probes the `mainline-<series>` profiles of those pins. It then opens a
`chore/since-refresh` pull request and dispatches loadcheck on that branch. A
person reviews and merges it. Between refreshes, `TestSinceTablesCoverKernel`
reads the helper, program, map and attach type enums from each kernel's BTF
and fails on any the tables lack.
The registry has no 4.20, 5.0, 5.1, 5.11, 5.12,
5.13 or 6.5, so the feature boundaries are bracketed, not bisected: JMP32
(5.1) and SECCOMP_RET_USER_NOTIF (5.0) between 4.19 and 5.4, atomics (5.12)
between 5.10 and 5.15, cpu v4 (6.6) between 6.1 and 6.6.

### How it boots

`internal/harness/vmrun` pulls the kernel from the registry with the
standard library (the digest of every manifest and layer is verified), writes
a cpio initramfs holding the static test binary and a tiny init
(`internal/harness/cmd/bpf-loadcheck-init`), and starts `qemu-system-x86_64` with that kernel
and initramfs, two serial ports and no disk or network. The init mounts proc,
sysfs, devtmpfs, bpffs, debugfs, tracefs and cgroup2, lifts RLIMIT_MEMLOCK,
runs the binary, sends the results file back over the second serial port
(framed and checksummed; the kernel prints only to the first, so its messages
cannot break the frames) and restarts the machine, which `-no-reboot` turns into
qemu exiting. It needs nothing but qemu: no vimto, no virtme-ng, and on Linux
no Docker. The test binary must be static
(`CGO_ENABLED=0`) and linux/amd64.

### Where it runs

- Linux: qemu runs directly, with KVM if `/dev/kvm` is usable and otherwise
  with TCG (software emulation). Install `qemu-system-x86`.
- macOS: `make -C internal/harness loadcheck` runs qemu in a Docker container
  (`internal/harness/cmd/bpf-loadcheck/Dockerfile`), because Docker Desktop has
  no KVM. The guest is software-emulated (TCG);
  on Apple silicon the container is arm64 so that only the guest is
  emulated. A kernel boots in about two seconds, but CPU-heavy tests are
  many times slower than under KVM; `-timeout` (default 20m per kernel)
  bounds a run. With Homebrew qemu installed, `LOADCHECK_DOCKER=0 make -C
  internal/harness loadcheck` runs it natively instead.
- CI: `.github/workflows/loadcheck.yml` (manual and weekly, not on every
  push) runs one job per pinned kernel with KVM enabled, uploads each
  kernel's results as an artifact and aggregates them with `bpf-loadcheck
  matrix`.

## Verifier selftest corpus

The Linux kernel ships a large set of BPF verifier tests
(`tools/testing/selftests/bpf/progs/verifier_*.c`), each program annotated with
the outcome the kernel expects (`__success`, `__failure`, `__msg`, `__retval`).
`internal/harness/selftests` loads the compiled objects with this module's own
ELF loader and counts how often `ebpf.Validate` and the interpreter agree with those
annotations. A disagreement is counted and does not fail the test. The sources are GPL-2.0, so
they are fetched and compiled at build time, never committed (see
`internal/harness/selftests/README.md`).

```
make -C internal/harness corpus        # needs docker and network: builds Linux v7.3's selftests into build/selftests
make -C internal/harness corpus-test   # runs TestCorpus on that corpus and logs the summary
```

`make -C internal/harness corpus` keeps its source and header cache in
`~/.cache/bpf-selftests/v7.3` (`SELFTESTS_CACHE`), so `make -C internal/harness
loadcheck-clean` does not force a refetch. When `build/selftests` exists, the loadcheck targets
also mount it in the guest kernel, so the same objects are loaded by real
kernels. `SELFTESTS_RESULTS=/abs/file make -C internal/harness corpus-test` writes one JSON line per
case.

In CI, the build job of `.github/workflows/loadcheck.yml` builds the corpus
(cached on the hash of `build.sh`, `Dockerfile` and `kernels.txt`) and runs
`TestCorpus`. The summary appears in the job summary of the workflow run, and
the raw output and JSON lines are the `selftests-corpus-test` artifact. The
matrix job adds the per-kernel corpus table to its summary.

## Regenerating fixtures

`go generate -tags fixtures ./...` (run from the repository root) regenerates
every fixture set, root first because the eBPF xdp goldens read
`testdata/pcap`. Afterwards
`git status --porcelain testdata cbpf/testdata ebpf/testdata seccomp/testdata`
must be empty, because all outputs are byte-reproducible. The reference outputs
were made with tcpdump 4.99.1 / libpcap 1.10.1 and text2pcap from Wireshark
4.6.9.

### Scripts and the tools they need

Each script can also be run on its own from the repository root:

| Script | Needs |
|---|---|
| `sh testdata/gen.sh` | `text2pcap` (Wireshark), `python3` (`TEXT2PCAP=`, `PYTHON=`) |
| `sh cbpf/testdata/gen.sh` | `tcpdump` (`TCPDUMP=`), after `testdata/gen.sh` has written `testdata/pcap` |
| `sh seccomp/testdata/libseccomp/gen.sh` | docker (libseccomp 2.5.5 is built in the image defined by `seccomp/testdata/libseccomp/Dockerfile`) |
| `sh cbpf/testdata/asm/gen.sh` | docker (the kernel's `bpf_asm` at v6.12 is built in the image defined by `cbpf/testdata/asm/Dockerfile`) |
| `sh cbpf/testdata/ext/gen.sh` | docker, a host `tcpdump`, `python3` |
| `sh ebpf/testdata/clang/gen.sh` | clang, `llvm-objcopy`, `llvm-objdump` with the BPF target (found by `scripts/lib/tools.sh`, override with `LLVM_BIN`) |
| `sh ebpf/testdata/compute/gen.sh` | the same LLVM tools plus `llvm-nm` and a host C compiler (`BPF_CC`, `OBJCOPY`, `LLVM_NM`, `HOST_CC`) |
| `sh ebpf/testdata/xdp/gen.sh` | clang with the BPF target and `tshark` (`BPF_CC`, `TSHARK`) |
| `sh ebpf/testdata/conformance/gen.sh [sha]` | `git` and network access; update the pin in `SOURCES.md` if you change it |

Outputs are deterministic. The scripts find their tools with `scripts/lib/tools.sh`: first on `PATH`, then in `~/.local/bin`, Homebrew and other well-known directories. For LLVM it takes the first directory whose clang and `llvm-mc` handle BPF `-mcpu=v4` and that has the other `llvm-*` tools, so the clang that ships with Xcode is skipped.
