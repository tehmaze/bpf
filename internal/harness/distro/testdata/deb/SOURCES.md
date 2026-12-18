# Fixture sources: deb packages

Real data, built or fetched on 2026-12-15. CI never regenerates it.

## Stub kernel packages

`gen.sh` and `build.sh` build five small `.deb` files with `dpkg-deb` in a
pinned container (`debian@sha256:bcaa875e17c4f1b71b5713e1ae5ae9ae71d1c4613ddd356fce7a6f5c27b6a82e`,
the linux/amd64 manifest of `debian:12`); `dpkg-build.version` records the
dpkg, xz and zstd that made them. A rerun is byte-identical.

They hold a synthetic bzImage (a valid x86 setup header and a version string,
no kernel; `stub-vmlinuz.bin` is a copy of the first) and/or
`config-debian-12.txt`, and are named like Debian and Ubuntu kernel packages.
The data archives are compressed differently on purpose: xz, zstd, gzip and an
uncompressed tar (Ubuntu builds its kernel packages that way). One package has
a bzImage that names another release than the package, which the extractor
must refuse.

`config-debian-12.txt` is the kernel config of
`linux-image-6.1.0-58-amd64-unsigned_6.1.194-1_amd64` (Debian 12, sha256
`5827a7dfc6b5446b127f7533d4d47bb392973f4457ba327db4d9981690029ed2`, from
`https://snapshot.debian.org/file/1982ec8d6e72118f332028765baee6948f5f83b5`),
trimmed by grep to the options `distro.Facts` and `distro.CheckBoot` read.

## Shared scripts

`lib.sh` holds the helpers of `debian/fetch.sh` and `ubuntu/fetch.sh`;
`oracle.sh` the dpkg oracle of `{debian,ubuntu}/userspace/gen.sh`.
