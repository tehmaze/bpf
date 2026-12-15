#!/bin/sh
# Records what dpkg says about the userspace packages in the official container
# image of each Ubuntu release (see ../../deb/oracle.sh), once per profile
# because the GA and HWE profiles pin different moments:
#
#   sh gen.sh [profile ...]       (needs docker; run it in this directory)
#
# Output: <profile>.txt with one "package version" line per package from
# dpkg-query. The resolver, reading the pinned indexes, must pick the same
# versions (TestUbuntuUserspaceMatchesDpkg). The images are the linux/amd64
# manifests of ubuntu:22.04, 24.04 and 26.04, pinned by digest.
set -eu
cd "$(dirname "$0")"
. ../../deb/oracle.sh

J=ubuntu@sha256:b682e31336cc8e0a73ed91ab32b7a95e32591c5ff09994490a20accf9b3600f9
N=ubuntu@sha256:b7521181b30c566b297c6b60a0a59124213353c05552c67c76285ffef2866486
R=ubuntu@sha256:59ece4bf6b7ecc5850550e13c2703fd252715fa4b0108bddb402651f68274c4c
TARGETS="
ubuntu-22.04 $J
ubuntu-22.04-hwe $J
ubuntu-24.04 $N
ubuntu-24.04-hwe $N
ubuntu-26.04 $R
ubuntu-26.04-hwe $R
"
echo "$TARGETS" | grep . | while read -r profile image; do
	if [ $# -gt 0 ]; then
		case " $* " in *" $profile "*) ;; *) continue ;; esac
	fi
	oracle "$profile" "$image" "main universe" > "$profile.txt"
	echo "$profile:"; cat "$profile.txt"
done
