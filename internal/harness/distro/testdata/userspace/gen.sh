#!/bin/sh
# Records what rpm says about the userspace packages in the official container
# image of each RPM distro, after installing them from the same repository
# snapshot the resolver tests read (../repo, fetched by ../fetch.sh):
#
#   sh gen.sh [name ...]       (needs docker; run it right after ../fetch.sh)
#
# Output: <name>.txt with one "package version-release" line per package, from
# "rpm -q --qf". The resolver, reading ../repo/<name>-*/primary.xml, must pick
# the same versions (TestUserspaceMatchesRpm). The images are the linux/amd64
# manifests, pinned by digest. Their own repositories are disabled; the
# snapshot's are enabled instead, so the only thing under test is which
# version the index says is newest.
set -eu
cd "$(dirname "$0")"

# name  image@digest  baseos-url  appstream-url
TARGETS='
almalinux-9.4 almalinux@sha256:6cdbb0bf466b78bd5bab92ae524e6ed5d75507075399d11c2b635e15e1880e74 https://vault.almalinux.org/9.4/BaseOS/x86_64/os/ https://vault.almalinux.org/9.4/AppStream/x86_64/os/
rocky-9.4 rockylinux/rockylinux@sha256:91d9f5f32ede7bc02320fef2e0de570bf8f71020c61f792dca8aeae8e219fc92 https://dl.rockylinux.org/vault/rocky/9.4/BaseOS/x86_64/os/ https://dl.rockylinux.org/vault/rocky/9.4/AppStream/x86_64/os/
centos-stream-9 quay.io/centos/centos@sha256:7abbdb4842c40d0799a8d289b4e843d13e29693da39068972f3f15b887069e2f https://mirror.stream.centos.org/9-stream/BaseOS/x86_64/os/ https://mirror.stream.centos.org/9-stream/AppStream/x86_64/os/
centos-stream-10 quay.io/centos/centos@sha256:c6855b54dfe72a03a8f66fa7c05b2faa8a4678a323482a96b352876e91490c14 https://mirror.stream.centos.org/10-stream/BaseOS/x86_64/os/ https://mirror.stream.centos.org/10-stream/AppStream/x86_64/os/
oracle-9 oraclelinux@sha256:ea46b7a17f6f8497a1fd6fc02c5d08be189dbc0df8f91a2ab85946504ad8a735 https://yum.oracle.com/repo/OracleLinux/OL9/baseos/latest/x86_64/ https://yum.oracle.com/repo/OracleLinux/OL9/appstream/x86_64/
'

echo "$TARGETS" | grep . | while read -r name image baseos appstream; do
	if [ $# -gt 0 ]; then
		case " $* " in *" $name "*) ;; *) continue ;; esac
	fi
	docker run --rm --platform linux/amd64 --entrypoint sh "$image" -c "
set -eu
cat > /tmp/pinned.repo <<REPO
[pinned-baseos]
name=baseos
baseurl=$baseos
gpgcheck=0
[pinned-appstream]
name=appstream
baseurl=$appstream
gpgcheck=0
REPO
mkdir -p /tmp/repos && mv /tmp/pinned.repo /tmp/repos/
dnf -y -q --setopt=reposdir=/tmp/repos --setopt=install_weak_deps=0 --setopt=tsflags=nodocs --setopt=strict=0 install systemd libseccomp crun runc >/dev/null
rpm -q --qf '%{NAME} %{VERSION}-%{RELEASE}\n' systemd libseccomp crun runc | grep -v 'is not installed' | sort
" > "$name.txt"
	echo "$name:"; cat "$name.txt"
done
