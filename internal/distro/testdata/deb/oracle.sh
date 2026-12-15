#!/bin/sh
# oracle PROFILE IMAGE COMPONENTS: records what dpkg says about the userspace
# packages in the official container image of a deb distro, after installing
# them from the archive snapshots the profile's userspace pins name (the
# "userspace" lines of ../../kernels.txt). Prints "package version" lines from
# dpkg-query, epoch included, to stdout.
#
# The images carry no CA certificates: ca-certificates is installed first,
# from the image's own sources, so apt can read the snapshots over https.
# The container's own sources are removed and the pinned snapshots are the
# only ones, so the only thing under test is which version the pinned indexes
# say is newest. Nothing is loaded into a kernel: the container only unpacks
# packages.
oracle() {
	profile=$1 image=$2 comps=$3
	list=$(grep -E "^userspace +$profile " ../../../kernels.txt | while read -r _ _ _ url _; do
		root=${url%%dists/*}
		rest=${url#"$root"dists/}
		dist=${rest%%/*}
		echo "deb [trusted=yes] $root $dist $comps"
	done | sort -u)
	{
		echo 'set -eu'
		echo 'apt-get update -qq >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends ca-certificates >/dev/null 2>&1'
		echo 'rm -f /etc/apt/sources.list /etc/apt/sources.list.d/* /var/lib/apt/lists/*_*'
		echo "cat > /etc/apt/sources.list.d/pinned.list <<'LIST'"
		echo "$list"
		echo 'LIST'
		echo 'echo "Acquire::Check-Valid-Until \"false\"; Acquire::Retries \"5\";" > /etc/apt/apt.conf.d/99snapshot'
		echo 'apt-get update -qq >/dev/null'
		echo 'DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends systemd libseccomp2 runc crun >/dev/null 2>&1'
		echo "dpkg-query -W -f '\${Package} \${Version}\\n' systemd libseccomp2 runc crun | sort"
	} | docker run --rm -i --platform linux/amd64 --entrypoint sh "$image" -s
}
