#!/bin/sh
# Records what dpkg says about the userspace packages in the official container
# image of each Debian release (see ../../deb/oracle.sh):
#
#   sh gen.sh [profile ...]       (needs docker; run it in this directory)
#
# Output: <profile>.txt with one "package version" line per package from
# dpkg-query. The resolver, reading the pinned indexes, must pick the same
# versions (TestDebianUserspaceMatchesDpkg). The images are the linux/amd64
# manifests of debian:12 and debian:13, pinned by digest.
set -eu
cd "$(dirname "$0")"
. ../../deb/oracle.sh

TARGETS='
debian-12 debian@sha256:bcaa875e17c4f1b71b5713e1ae5ae9ae71d1c4613ddd356fce7a6f5c27b6a82e
debian-13 debian@sha256:1c2fd3096624441883bc13fd646c376664b3ee8a990fde0f6246e567349512e9
'
echo "$TARGETS" | grep . | while read -r profile image; do
	if [ $# -gt 0 ]; then
		case " $* " in *" $profile "*) ;; *) continue ;; esac
	fi
	oracle "$profile" "$image" main > "$profile.txt"
	echo "$profile:"; cat "$profile.txt"
done
