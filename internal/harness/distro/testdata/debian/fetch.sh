#!/bin/sh
# Records what the Debian resolver reads from snapshot.debian.org, for the
# profiles in ../../../kernels.txt, into net/ with an index.txt mapping each URL to
# its file (names are the first 16 hex digits of the sha256 of the URL):
#
#   sh fetch.sh        (needs curl, jq, xz and awk; run it in this directory)
#
# Everything under net/ is real data of the day it was fetched, trimmed:
#   *.json     mr/package/linux/ keeps the versions of the 6.1 and 6.12 series;
#              binpackages keeps the unsigned images; binfiles is whole.
#   *.release  a Release file reduced to its header and the SHA256 lines of
#              {main,universe}/binary-{amd64,all}/Packages{,.xz}.
#   *.packages a decompressed Packages index reduced to the stanzas of the
#              kernel images and the userspace packages, and to the fields
#              Package, Version, Architecture, Filename, Size and SHA256.
#   *.deb      golang-github-containers-common, whole, as the index lists it.
# The snapshot URLs are permanent; mr/package/linux/ grows over time.
set -eu
cd "$(dirname "$0")"
KERNELS=../../kernels.txt
mkdir -p net
: > index.txt
# The manifest lines the recording is of, which the resolver tests compare with.
{
	echo '# The Debian lines of internal/harness/distro/kernels.txt on the day fetch.sh recorded'
	echo '# net/ from them; the resolver tests compare with these, not with the live'
	echo '# manifest, which the weekly profile refresh moves on.'
	grep -E '^(debian-|userspace +debian-)' "$KERNELS"
} > kernels.txt

. ../deb/lib.sh

# the manifest's Debian pins and kernels
grep -E '^userspace +debian-' "$KERNELS" | while read -r _ profile _ url sum; do
	dist=${url%/*/*/*}/        # .../dists/<dist>/
	rel=${dist}Release
	if ! grep -q "^$rel	" index.txt; then
		f=$(rec_raw "$rel" release)
		trim_release < "$f" > "${f%.raw}"; index "$rel" "${f%.raw}"
	fi
	f=$(rec_raw "$url" xz)
	xz -dc < "$f" | trim_packages > "${f%.xz.raw}.packages"; index "$url" "${f%.xz.raw}.packages"
done

grep -E '^debian-' "$KERNELS" | while read -r profile _ stem sum url; do
	name=${stem%%_*}; rest=${stem#*_}; ver=${rest%%_*}
	for u in "https://snapshot.debian.org/mr/package/linux/" \
		"https://snapshot.debian.org/mr/package/linux/$ver/binpackages" \
		"https://snapshot.debian.org/mr/binary/$name/$ver/binfiles?fileinfo=1"; do
		f=$(rec_raw "$u" json)
		case $u in
		*/package/linux/) jq -c '.result |= map(select(.version | test("^6\\.(1|12)\\.")))' < "$f" ;;
		*/binpackages) jq -c '.result |= map(select(.name | test("^linux-image-.*-unsigned$")))' < "$f" ;;
		*) jq -c . < "$f" ;;
		esac > "${f%.raw}"
		index "$u" "${f%.raw}"
	done
done

# containers-common of each pinned index
grep -E '^userspace +debian-' "$KERNELS" | while read -r _ profile _ url sum; do
	root=${url%%dists/*}
	f=net/$(h "$url").packages
	awk '/^Package: /{p = ($2 == "golang-github-containers-common")} p && /^Filename: /{print $2}' "$f" | while read -r fn; do
		u=$root$fn
		grep -q "^$u	" index.txt && continue
		r=$(rec_raw "$u" deb); mv "$r" "${r%.raw}"; index "$u" "${r%.raw}"
	done
done
sort -u -o index.txt index.txt
rm -f net/*.raw
