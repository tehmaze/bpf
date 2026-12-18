# Fixture sources: Debian

Real data fetched on 2026-12-15 by `fetch.sh`, which reads the Debian lines of
`../../kernels.txt` and keeps a copy of them in `kernels.txt`. The resolver
tests compare with that copy, so a newer manifest does not need new fixtures.
`index.txt` maps each URL the resolver requests to its
file under `net/` (file names are the first 16 hex digits of the sha256 of
the URL). The snapshot archive URLs are permanent; `mr/package/linux/` grows.

| URL | file | trimmed to |
|---|---|---|
| https://snapshot.debian.org/mr/package/linux/ | `net/*.json` | versions of the 6.1 and 6.12 series |
| https://snapshot.debian.org/mr/package/linux/6.1.194-1/binpackages and 6.12.121-1 | `net/*.json` | the `linux-image-*-unsigned` binaries |
| https://snapshot.debian.org/mr/binary/linux-image-6.1.0-58-amd64-unsigned/6.1.194-1/binfiles?fileinfo=1 and the trixie one | `net/*.json` | whole |
| https://snapshot.debian.org/archive/debian-security/20261207T211354Z/dists/bookworm-security/Release (also `debian/.../bookworm`, `bookworm-updates`, and the trixie ones at 20261207T121001Z) | `net/*.release` | the header and the SHA256 lines of `main/binary-{amd64,all}/Packages{,.xz}` |
| the matching `main/binary-{amd64,all}/Packages.xz` of each | `net/*.packages` | decompressed; the stanzas of systemd, libseccomp2, runc, crun, containers-common, golang-github-containers-common and the kernel images, with the fields Package, Version, Architecture, Filename, Size, SHA256 |
| https://snapshot.debian.org/archive/debian/20261207T211354Z/pool/main/g/golang-github-containers-common/golang-github-containers-common_0.50.1+ds1-4_all.deb and the trixie 0.62.2+ds1-2 | `net/*.deb` | whole (36 and 47 KB); read for `containers.conf` |

The real files are bigger than the excerpts, so the pinned hashes in
`kernels.txt` (of the whole indexes) are not checked against the excerpts; the
fixture fetcher checks only the whole `.deb` files.

## userspace/<profile>.txt

`dpkg-query -W -f '${Package} ${Version}\n' systemd libseccomp2 runc crun` in
the official container image of the release (linux/amd64 manifests of
`debian:12` and `debian:13`, pinned by digest in `userspace/gen.sh`) after
installing the four packages from the snapshot indexes the profile pins
(`../deb/oracle.sh`). The epoch, if any, is part of the recorded version.
