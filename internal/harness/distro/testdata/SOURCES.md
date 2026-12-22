# Fixture sources

Everything here is real data, fetched on 2026-12-15 unless a line says
otherwise. The scripts that produced it sit next to it. CI never regenerates
it: upstream moves on, and a fixture is a fixed fact.

The deb family's fixtures are described in `deb/SOURCES.md`,
`debian/SOURCES.md` and `ubuntu/SOURCES.md`.

## repo/<name>/{repomd.xml,primary.xml}

`repomd.xml` is as published. `primary.xml` is the decompressed primary index
trimmed by `fetch.sh` to the kernel and userspace packages the tests read (and
`bash` as an unrelated package); provides, requires and file lists are
dropped. The `<package>` elements are otherwise as published.

| name | repository |
|---|---|
| almalinux-9.4-baseos | https://vault.almalinux.org/9.4/BaseOS/x86_64/os/ |
| almalinux-9.4-appstream | https://vault.almalinux.org/9.4/AppStream/x86_64/os/ |
| rocky-9.4-baseos | https://dl.rockylinux.org/vault/rocky/9.4/BaseOS/x86_64/os/ |
| rocky-9.4-appstream | https://dl.rockylinux.org/vault/rocky/9.4/AppStream/x86_64/os/ |
| centos-stream-9-baseos | https://mirror.stream.centos.org/9-stream/BaseOS/x86_64/os/ |
| centos-stream-9-appstream | https://mirror.stream.centos.org/9-stream/AppStream/x86_64/os/ |
| centos-stream-10-baseos | https://mirror.stream.centos.org/10-stream/BaseOS/x86_64/os/ |
| centos-stream-10-appstream | https://mirror.stream.centos.org/10-stream/AppStream/x86_64/os/ |
| oracle-9-baseos | https://yum.oracle.com/repo/OracleLinux/OL9/baseos/latest/x86_64/ |
| oracle-9-appstream | https://yum.oracle.com/repo/OracleLinux/OL9/appstream/x86_64/ |
| oracle-9-uekr7 | https://yum.oracle.com/repo/OracleLinux/OL9/UEKR7/x86_64/ |
| oracle-9-uekr8 | https://yum.oracle.com/repo/OracleLinux/OL9/UEKR8/x86_64/ |
| oracle-9-uekr8-aarch64 | https://yum.oracle.com/repo/OracleLinux/OL9/UEKR8/aarch64/ (fetched on 2026-12-22) |

The AlmaLinux and Rocky vault indexes are frozen. The CentOS Stream and Oracle
indexes are rolling: the checksums in their `repomd.xml` and the newest kernel
in their `primary.xml` describe the moment of the fetch.

## userspace/<name>.txt

`rpm -q --qf '%{NAME} %{VERSION}-%{RELEASE}\n' systemd libseccomp crun runc`
in the official container image of the distro (pinned by digest in
`userspace/gen.sh`, linux/amd64) after installing the four packages from the
repository snapshot of `repo/`. A package the distro does not ship (runc on
CentOS Stream 10) has no line.

## rpm/

- `stub-*.rpm`, `stub-vmlinuz.bin`, `rpm-build.version`: built by `rpm/gen.sh`
  with rpmbuild in a pinned AlmaLinux 9.4 container. Byte-identical on rerun.
  They hold a stub bzImage (a valid x86 setup header and version string, no
  kernel) and `config-rhel-9.4.txt`.
- `rpm/config-rhel-9.4.txt`: the kernel config of `kernel-core-5.14.0-427.42.1.el9_4.x86_64`
  (https://vault.almalinux.org/9.4/BaseOS/x86_64/os/Packages/kernel-core-5.14.0-427.42.1.el9_4.x86_64.rpm,
  sha256 dd6db79dfa425f432062215de60d475772f8ee5bb3d612ea0fa7f596547d27e3),
  trimmed to the options the package reads, by grep.

## bzimage/<profile>.bin

Synthetic. `bzimage/gen.go` writes them (`go run gen.go` in that directory)
and the output is byte-identical on rerun. Each holds only an x86 boot
protocol setup header (setup_sects, the `HdrS` signature, the protocol
version, the kernel_version pointer) and a version string, laid out after
Documentation/arch/x86/boot.rst. No kernel and no bytes of any real image.
The release strings and the header variety follow the kernels the profiles
name:

| file | release | setup_sects | protocol |
|---|---|---|---|
| rhel-9.4.bin | 5.14.0-427.42.1.el9_4.x86_64 | 39 | 2.15 |
| centos-stream-10.bin | 6.12.0-292.el10.x86_64 | 31 | 2.16 |
| oracle-9-uek8.bin | 6.12.0-209.119.7.1.el9uek.x86_64 | 39 | 2.20 |
