# systemd sources and goldens

The group tables in `seccomp/zsystemd.go` come from systemd
(https://github.com/systemd/systemd and systemd-stable, LGPL-2.1-or-later), as lists of names
only, extracted by `seccomp/internal/mksystemd`. No systemd source text is kept
in this repository; the generator fetches these files at the commit each tag
points at and checks their SHA-256 (the pins are in
`internal/mksystemd/main.go`):

- `src/shared/seccomp-util.c`: the `syscall_filter_sets` table;
- `src/basic/syscall-list.txt` (v249 to v257) or
  `src/include/override/sys/syscall-list.txt` (v258, v259): the list that the
  `@known` group includes.

Releases, as the patch release of the distro build the oracle runs:

| Release | Tag | Repository | Oracle distro |
|---|---|---|---|
| 245 | v245.4 | systemd-stable | Ubuntu 20.04 |
| 249 | v249.11 | systemd-stable | Ubuntu 22.04 |
| 252 | v252.39 | systemd-stable | Debian 12 |
| 255 | v255.4 | systemd-stable | Ubuntu 24.04 |
| 256 | v256.17 | systemd | Fedora 41 |
| 257 | v257.13 | systemd | Debian 13 |
| 258 | v258.11 | systemd | Fedora 43 |
| 259 | v259.9 | systemd | Ubuntu 26.04 |

The tables follow the patch release, not the .0 tag: stable releases move
groups (v252.39 lists calls v252 did not) and the behaviour (from v256.17 a
service keeps write out of its filter). Ubuntu 26.04 ships systemd 259, not
258. RHEL 9 and clones ship 252 with downstream backports of their own, so
they are no oracle for the pinned 252 table.

The other directories here are the oracle: what each distro's own systemd
installs. `oracle/gen.sh` produces them (see its header); `INFO` in each names
the image digest and the systemd and libseccomp builds.

Each release directory holds the dumps of two machines, `aarch64/` and
`x86_64/`. systemd installs one filter per architecture of the machine: arm
and aarch64 on aarch64, x86, x32 and x86_64 on x86_64. The aarch64 dumps are
made on a developer machine (Apple silicon) and the x86_64 ones on an x86_64
host. A test fails when a release has the dumps of one machine and not those
of the other. A machine directory has the `INFO` and `syscall-filter.txt` of
its own run; the ones in the release directory come from the first machine
that ran the release (aarch64), and older aarch64 runs left only those.
gen.sh writes `syscall-filter.txt` without the last comment block of
`systemd-analyze`, which lists the calls of the running kernel that no group
has; the older files in the release directories still have it.

The `systemd-oracle` workflow runs `oracle/drift.sh` weekly on an x86_64
runner. It makes the dumps of both trees (these and the drop-ins of
`seccomp/policy/testdata/systemd`) anew with real systemd, replays them with
the oracle tests, and fails when they differ from the committed ones, apart
from the kernel line of `INFO`. The comparison skips `archs-multi` of v245,
whose systemd orders the architecture checks differently on each run; the
replay still judges it. A run on a branch uploads the dumps, so it can also
make the x86_64 goldens of a new release or unit.
