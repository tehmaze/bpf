# systemd sources and goldens

The group tables in `seccomp/zsystemd.go` come from systemd
(https://github.com/systemd/systemd and systemd-stable, LGPL-2.1-or-later), as lists of names
only, extracted by `seccomp/internal/mksystemd`. No systemd source text is kept
in this repository; the generator fetches these files at the commit each tag
points at and checks their SHA-256 (the pins are in
`internal/mksystemd/main.go`):

- `src/shared/seccomp-util.c`: the `syscall_filter_sets` table;
- `src/shared/syscall-names.text` (v247),
  `src/basic/syscall-list.txt` (v248 to v257) or
  `src/include/override/sys/syscall-list.txt` (v258 and later): the list that
  the `@known` group includes (v245 and v246 have no `@known`).

Every release from 245 has a table, and a real systemd of every release was
booted and its installed filters compared with the model (the oracle rows
without a build column in `oracle/releases.tsv`). The tag is the one in
`internal/mksystemd/main.go`: the patch release that the oracle distro ships,
or the newest patch release of the series where the oracle did not constrain
it.

| Release | Tag | Repo | Oracle |
|---|---|---|---|
| 245 | v245.4 | systemd-stable | Ubuntu 20.04 |
| 246 | v246.15 | systemd-stable | Fedora 33 |
| 247 | v247.6 | systemd-stable | nixpkgs, nixos-21.05 |
| 248 | v248.10 | systemd-stable | Fedora 34 |
| 249 | v249.11 | systemd-stable | Ubuntu 22.04 |
| 250 | v250.9 | systemd-stable | nixpkgs, nixos-22.05 |
| 251 | v251.16 | systemd-stable | nixpkgs, nixos-22.11 |
| 252 | v252.39 | systemd-stable | Debian 12 |
| 253 | v253.6 | systemd-stable | nixpkgs, nixos-23.05 |
| 254 | v254.10 | systemd-stable | nixpkgs, nixos-23.11 |
| 255 | v255.4 | systemd-stable | Ubuntu 24.04 |
| 256 | v256.17 | systemd | Fedora 41 |
| 257 | v257.13 | systemd | Debian 13 |
| 258 | v258.11 | systemd | Fedora 43 |
| 259 | v259.9 | systemd | Ubuntu 26.04 |
| 260 | v260.5 | systemd | nixpkgs, nixos-26.05 |
| 261 | v261.2 | systemd | nixpkgs, master (September 2026) |
| 262 | v262.2 | systemd | nixpkgs, nixos-26.11 |

Release 0 means the newest release (262).

The behaviour rules (`sdBehavior` in `systemd_behavior.go`) follow the release
that introduced each change, read from the sources of the release tags; the
oracle rows confirm them for every release. The `@known` list
of v247 is `syscall-names.text` as it stands, with the architecture-specific
names (`arm_*`, `s390_*`) that a build for another architecture would drop, as
in the lists of later releases.

The tables follow the patch release, not the .0 tag: stable releases move
groups (v252.39 lists calls v252 did not) and the behaviour (from v256.17 a
service keeps write out of its filter). Ubuntu 26.04 ships systemd 259, not
258.

RHEL 9 and 10 and their clones ship systemd 252 and 257 with downstream
backports, so their groups differ from the upstream tables above. They have
tables of their own, selected by `SystemdOptions.Build`:

| Release | Build | Package | Oracle distro |
|---|---|---|---|
| 252 | el9 | 252-79.el9_9.1 | AlmaLinux 9 |
| 257 | el10 | 257-33.el10 | AlmaLinux 10 |

These tables come from the `systemd-analyze syscall-filter` output that the
oracle committed for the row (`v252-almalinux9`, `v257-almalinux10`), not from
systemd sources. `mksystemd -builds` reads the listing of both machines, fails
unless they are the same file and have the SHA-256 pinned in
`internal/mksystemd/builds.go`, and writes `zsystemd_builds.go` without network
access. The row names its build in the last column of `oracle/releases.tsv`
and in the `build:` line of `INFO`; the oracle tests read it from there.

The listing was also compared on x86_64 with Rocky Linux, Oracle Linux, CentOS
Stream and Red Hat UBI, release 9 (252-78.el9 to 252-79.el9_9.1) and release 10
(257-33.el10 to 257-41.el10): all five give the same groups per release. The
filter dumps of Oracle Linux and Rocky Linux 9 and 10 on x86_64 are byte for
byte those of AlmaLinux; only AlmaLinux's are committed.

## nixpkgs builds

The oracle rows of the `nix` family boot the systemd of a nixpkgs revision,
the build NixOS ships. nixpkgs patches systemd, so the patches of each
revision in `oracle/releases.tsv` were read (December 2026) for changes to the
filters: the files under `pkgs/os-specific/linux/systemd/` and the upstream
commits that `default.nix` fetches.

| systemd | nixpkgs | Local patches | Fetched upstream commits |
|---|---|---|---|
| 247.6 | nixos-21.05 | 19 | `ab1aa63` (rfkill, compiler warning), `441e011` (unit-name, CVE-2021-33910) |
| 250.9 | nixos-22.05 | 19 | none |
| 251.16 | nixos-22.11 | 19 | none |
| 253.6 | nixos-23.05 | 19 | none |
| 254.10 | nixos-23.11 | 19 | none |
| 260.5 | nixos-26.05 | 6 | none |
| 261.2 | master, September 2026 | 6 | `266b3e5` (core, D-Bus queue dispatch) |
| 262.2 | nixos-26.11 | 5 | none |

No patch of any revision mentions seccomp or a system call, or changes
`seccomp-util.c`, `load-fragment.c` or the code that starts a service. They
adapt systemd to the file layout of NixOS: where units, hwdb files, time zones
and shutdown scripts are looked up, what is unmounted at shutdown, the default
`PATH`, and hostnamed, localed and timedated methods that NixOS disables. The
builds before 260 search `/etc` only for unit files, which is why
`Dockerfile.nix` sets `SYSTEMD_UNIT_PATH`.

nixpkgs went from 247.6 to 249.4, so the 248 row is Fedora 34. The 246 row is
Fedora 33: the libseccomp 2.5.0 of nixos-20.09 fails to install two of the three
filters on a current kernel ("Operation canceled").

Read the patches again when a row moves to another revision.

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
from the kernel line of `INFO`. The comparison skips `archs-multi` of v245 to
v247, whose systemd orders the architecture checks differently on each start;
the replay still judges it. A run on a branch uploads the dumps, so it can also
make the x86_64 goldens of a new release or unit.

`directive-mdwe` of v254 has no dump. On Linux 6.3 and later that systemd
applies `MemoryDenyWriteExecute=` with `prctl(PR_SET_MDWE)` and installs no
filter, and the oracle runs on such kernels. gen.sh checks with
`prctl(PR_GET_MDWE)` that a unit under the drop-in has the setting.
