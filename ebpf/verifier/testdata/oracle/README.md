# Verifier oracle table

What the Linux verifier said about two program corpora on the 13 pinned
kernels (4.19 to 7.3). The table lets tests compare `ebpf/verifier` with the
kernel without booting a VM.

- `verdicts.tsv` has one line per case and one column per kernel, in the order
  of `internal/harness/vmrun/kernels.txt`. The header line starts with `#` and names
  each kernel by its full release. The first two columns are the suite and the
  case. A cell is one of:
  - `A`: the kernel loaded the program.
  - `R:<kind>`: the kernel rejected it. The kind is a slug of the verifier's
    message with the instruction index, register names, numbers and quoted
    text removed, cut to six words.
  - `I:<reason>`: the result says nothing about the verifier, for example
    `attach-target-missing` (the release's BTF lacks the function, hook,
    tracepoint or iterator the program attaches to), `needs-attach-target`,
    `map-create-failed`, `prog-type-unsupported`,
    `btf-unsupported`, `kernel-crash` or `skip:<why the corpus loader did not
    make a case of it>`.
  - `-`: no record for this kernel.
- `messages.tsv` has the suite, the case, the kernel series and the first
  error line that `loadcheck.ParseLog` found in the verifier log of each
  rejection, as the loadcheck record kept it. Messages that a kernel prints
  over several lines appear by their first line only.

There are two suites:

- `selftests`: the programs of the kernel's own verifier selftests, built from
  Linux v7.3 (commit c03c1a14507dfaf8b856c2608f9ac216021fc222) with clang
  19.1.7, as recorded in `build/selftests/BUILD.txt` and `SOURCES.txt` by
  `make -C internal/harness corpus`. The case is `file:function`. Only kernel log messages and
  verdicts are kept here; the selftest sources and objects are GPL-2.0 and
  stay out of the repository.
- `verifier-clang`: the little-endian fixtures of `ebpf/testdata/clang`,
  loaded as the program type of their section (`socket` as a socket filter,
  `tc` as sched_cls, `text` as a socket filter). They are freestanding
  functions without a context argument and with unrelocated calls, so every
  kernel rejects every one of them. The messages still show which check
  fires first.

`helpers.tsv` records which helpers a program of each BTF attach kind may
call on each release: one row per kind (`fentry`, `fexit`, `tp_btf`,
`lsm`) and helper, with one cell per kernel. `y` means the kernel offers the helper to that kind. `n` means it
refuses it, or offers it and then fails every load with ENOTSUPP, as
`bpf_get_func_ip` does in `tp_btf` and `lsm` programs. `-` means the
release has no record. Each probe calls the helper with no arguments from
a program that is not sleepable, so `y` only means the kernel offers the
helper. A helper that may sleep shows `y`, yet the kernel refuses it in a
program that is not sleepable.
`TestTraceHelpersCallable` checks the tracing and LSM helpers that the
verifier judges against this table.

## How it was made

`TestSelftestCorpus` and `TestVerifierClangFixtures` in package `loadcheck`
ran once in the qemu guests of `bpf-loadcheck` (one disposable VM per kernel,
20 minute limit each, KVM) on an amd64 Linux machine, on 2026-12-21. The
guests boot with `lsm=capability,bpf`, so LSM programs attach, and tracing,
LSM and iterator programs load against the vmlinux BTF of their release:

    make -C internal/harness loadcheck-matrix LOADCHECK_DOCKER=1 \
        LOADCHECK_ARGS='-test.v -test.run "TestSelftestCorpus|TestVerifierClangFixtures"' \
        LOADCHECK_RUN='docker run --rm --device /dev/kvm ... build/bpf-loadcheck-linux run -cache /cache' \
        LOADCHECK_FLAGS='<the Makefile flags> -data build/selftests -data ebpf/testdata/clang'

Programs known to crash a release (`knownCrashes` in the test) are not
loaded there and show as `I:kernel-crash`. No guest crashed or timed out. On 7.0 to 7.3 the
guests also load `bpf_testmod`, so the selftests that call its kfuncs
load. The helper probe of `loadcheck` ran in the same guests: on 5.10 and
later, it loads every helper the release has in fentry and fexit programs
attached to `bpf_fentry_test1`, a `tp_btf` program on `sched_switch` and an
`lsm` program on `file_open`.

Seven cases were recorded on 2026-12-22 in the same guests, under software
emulation: `null_check` and `no_null_check` of `verifier_lsm`,
`test_trace_iter` of `verifier_sockmap_mutate`, `iter_maps2` of
`verifier_arena`, and `no_rewrite_netfilter_fixed`,
`no_rewrite_netfilter_helper_read_fixed` and
`no_rewrite_netfilter_helper_write_fixed` of `verifier_ctx`. Those guests had
no `bpf_testmod`, so `no_rewrite_netfilter_kfunc_fixed` has no record on 7.0
to 7.3.

## Regenerating

After a sweep, with the `<series>.jsonl` files in a directory:

    go run -C internal/harness ./cmd/oraclegen -root ../.. -results build/loadcheck

The command rewrites `verdicts.tsv` and `messages.tsv`, and
`helpers.tsv` when the sweep has helper probes, and prints the accepted, rejected,
inconclusive and missing counts of each suite and kernel.

## Agreement matrix and known gaps

`TestAgreement` in `internal/harness/agreement` runs `verifier.Verify` on every case that a
kernel judged (an `A` or `R:` cell), once per kernel with `WithKernel`, and
sorts the answer into a category: `agree` (with `agree-kind` for rejections
whose kind matches the kernel's), `we-accept-kernel-rejects`,
`we-reject-kernel-accepts`, `not-judged`, `panic` or `timeout`.

- `matrix.md` counts the categories per suite and kernel.
- `known_gaps.tsv` has one line per case with at least one cell that is not
  `agree`: the suite, the case and one code per kernel column of
  `verdicts.tsv`. The codes are `.` agree, `n` not-judged, `U`
  we-accept-kernel-rejects, `x` we-reject-kernel-accepts, `P` panic, `T`
  timeout and `-` not run (the kernel's cell is inconclusive). The test fails
  when a cell gets worse than recorded: a new gap, an `n` or `x` cell that
  turns into `U`, or an unrecorded panic. Our messages for the gaps go to the
  test log only (`go test -v`).

A verdict never depends on how fast the machine is. The walk stops at its
complexity limit, which counts processed instructions, so a slow machine
reaches the same verdict later. Each case also runs under a wall-clock limit
of 10 minutes (`BPF_AGREEMENT_CASE_TIMEOUT` changes it) that only catches a
walk that hangs. Its cells count as `timeout` in the matrix and never fail the
test.

The selftest suite takes part only when `BPF_SELFTESTS_DIR` names the corpus
directory, and not in `-short` mode. Tracing and LSM programs are judged
against the vmlinux BTF of each release, read from the kernel cache of
`internal/harness/kernelbtf`. A release whose BTF is not cached leaves those
cells not judged, so record the matrix with the cache full. Both files are
generated:

    BPF_SELFTESTS_DIR=$PWD/build/selftests go test -C internal/harness ./agreement -run 'TestAgreement$' -update-agreement
