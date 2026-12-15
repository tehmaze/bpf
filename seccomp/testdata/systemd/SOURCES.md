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
