# Fixture sources: Ubuntu

Real data fetched on 2026-12-15 by `fetch.sh`, which reads the Ubuntu lines of
`../../kernels.txt` and keeps a copy of them in `kernels.txt`. The resolver
tests compare with that copy, so a newer manifest does not need new fixtures.

## lp/

Launchpad web service answers, `https://api.launchpad.net/devel`:

- `<series>.<package>.json`: `ubuntu/+archive/primary?ws.op=getPublishedBinaries&binary_name=<package>&exact_match=true&distro_arch_series=.../ubuntu/<series>/amd64&status=Published&order_by_date=true`,
  trimmed to the first 8 entries and to the fields binary_package_name,
  binary_package_version, pocket, status, self_link, date_published,
  component_name, architecture_specific. For `linux-image-generic` and
  `linux-image-generic-hwe-<YY.MM>` (the meta packages), and for
  `linux-image-unsigned-<abi>` and `linux-modules-<abi>` of the ABIs the
  profiles resolved to, in jammy, noble and resolute.
- `pub-<id>.json`: `.../+archive/primary/+binarypub/<id>?ws.op=binaryFileUrls&include_meta=true`,
  whole, for the publications in Release, Security and Updates of the newest
  version of each package above.

## pool/

Whole `.deb` files from `https://launchpad.net/ubuntu/+archive/primary/+files/<file>`:
the meta packages (about 3 to 12 KB; their control file names the kernel ABI)
and the containers-common packages of the pinned indexes (read for
`containers.conf`).

## net/ and index.txt

From `https://snapshot.ubuntu.com/ubuntu/<timestamp>/dists/<dist>/`:
`Release` (trimmed to the header and the SHA256 lines of
`{main,universe}/binary-{amd64,all}/Packages{,.xz}`) and the Packages indexes
of `main` and `universe` for each pocket, decompressed and trimmed as in
`../debian/SOURCES.md`. The timestamps are those of the profiles' pins.

26.04 is released (Ubuntu 26.04 LTS, Linux 7.0). `linux-image-generic-hwe-26.04`
exists and depends on the same 7.0.0-48 kernel as the GA meta package, so
`ubuntu-26.04-hwe` pins the same files as `ubuntu-26.04` until 26.04.2
brings a newer HWE kernel.

## userspace/<profile>.txt

As for Debian (`../debian/SOURCES.md`): dpkg-query in the official image
(`ubuntu:22.04`, `24.04` and `26.04`, linux/amd64 manifests pinned by digest in
`userspace/gen.sh`) after installing from the profile's pinned snapshot
indexes. One file per profile, because GA and HWE pin different moments.
