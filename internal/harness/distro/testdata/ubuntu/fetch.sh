#!/bin/sh
# Records what the Ubuntu resolver reads from Launchpad and snapshot.ubuntu.com,
# for the profiles in ../../kernels.txt:
#
#   sh fetch.sh        (needs curl, jq, xz and awk; run it in this directory)
#
# Everything is real data of the day it was fetched, trimmed.
#
#   lp/<series>.<package>.json   getPublishedBinaries for the package in the
#       series, amd64, status Published, newest first: the first 8 entries
#       with the fields name, version, pocket, status, self_link,
#       date_published, component_name and architecture_specific. The fixture
#       fetcher answers a query with a version filter from this file.
#   lp/pub-<id>.json             binaryFileUrls(include_meta=true) of the
#       publication <id>, whole, for the publications the resolver follows.
#   pool/<file>.deb              the meta packages and containers-common, whole.
#   net/*                        Release files, Packages indexes and
#       index.txt, as debian/fetch.sh records them.
set -eu
cd "$(dirname "$0")"
KERNELS=../../kernels.txt
LP=https://api.launchpad.net/devel
mkdir -p net lp pool
: > index.txt
# The manifest lines the recording is of, which the resolver tests compare with.
{
	echo '# The Ubuntu lines of internal/harness/distro/kernels.txt on the day fetch.sh recorded'
	echo '# net/ and lp/ from them; the resolver tests compare with these, not with the live'
	echo '# manifest, which the weekly refresh moves on.'
	grep -E '^(ubuntu-|userspace +ubuntu-)' "$KERNELS"
} > kernels.txt

. ../deb/lib.sh

lp_get() { sleep 1; curl -sSfL --retry 5 --retry-delay 5 -A 'bpf-distro-fixtures' "$@"; }

series_of() {
	case $1 in
	ubuntu-22.04*) echo jammy ;;
	ubuntu-24.04*) echo noble ;;
	ubuntu-26.04*) echo resolute ;;
	esac
}

# query SERIES NAME: the trimmed publications, recorded once.
query() {
	f=lp/$1.$2.json
	[ -s "$f" ] && return
	lp_get -G "$LP/ubuntu/+archive/primary" \
		--data-urlencode ws.op=getPublishedBinaries \
		--data-urlencode "binary_name=$2" --data-urlencode exact_match=true \
		--data-urlencode "distro_arch_series=$LP/ubuntu/$1/amd64" \
		--data-urlencode status=Published --data-urlencode order_by_date=true \
		--data-urlencode ws.size=30 |
		jq -c '{entries: (.entries | map({binary_package_name, binary_package_version, pocket, status, self_link, date_published, component_name, architecture_specific}) | .[0:8])}' > "$f"
}

# follow SERIES NAME VERSION: records the file list of the publications of the
# version in the shipped pockets, and returns the first .deb URL and hash.
follow() {
	jq -r --arg v "$3" '.entries[] | select(.binary_package_version == $v and (.pocket | IN("Release", "Security", "Updates"))) | .self_link' "lp/$1.$2.json" | while read -r link; do
		f=lp/pub-${link##*/}.json
		[ -s "$f" ] || lp_get "$link?ws.op=binaryFileUrls&include_meta=true" | jq -c . > "$f"
	done
}

# pool URL: records a .deb whole under its own name, checked against sha256.
pool() {
	f=pool/${1##*/}
	[ -s "$f" ] || { sleep 1; curl -sSfL --retry 5 -A 'bpf-distro-fixtures' -o "$f" "$1"; }
}

# newest SERIES NAME: the version of the first shipped-pocket entry, the one
# the resolver takes for a meta package (versions rise with dates).
newest() {
	jq -r '[.entries[] | select(.pocket | IN("Release", "Security", "Updates"))][0].binary_package_version' "lp/$1.$2.json"
}

grep -E '^ubuntu-[0-9.]+(-hwe)? ' "$KERNELS" | grep -E 'launchpad  linux-image-unsigned' | while read -r profile _ stem sum url; do
	series=$(series_of "$profile")
	name=${stem%%_*}; abi=${name#linux-image-unsigned-}; rest=${stem#*_}; ver=${rest%%_*}
	meta=linux-image-generic
	case $profile in *-hwe) v=${profile#ubuntu-}; meta=$meta-hwe-${v%-hwe} ;; esac
	for n in $meta $name linux-modules-$abi; do query "$series" "$n"; done
	mv_=$(newest "$series" "$meta")
	follow "$series" "$meta" "$mv_"
	follow "$series" "$name" "$ver"
	follow "$series" "linux-modules-$abi" "$ver"
done

# every file URL the followed publications list that is a meta package or the
# kernel packages is fetched by the tests' own cache; only the metas are kept
jq -r '.[] | select(.url | test("/linux-image-generic(-hwe-[0-9.]+)?_")) | .url' lp/pub-*.json | sort -u | while read -r u; do pool "$u"; done

# pinned indexes
grep -E '^userspace +ubuntu-' "$KERNELS" | while read -r _ profile _ url sum; do
	dist=${url%/*/*/*}/
	rel=${dist}Release
	if ! grep -q "^$rel	" index.txt; then
		f=$(rec_raw "$rel" release)
		trim_release < "$f" > "${f%.raw}"; index "$rel" "${f%.raw}"
	fi
	f=$(rec_raw "$url" xz)
	xz -dc < "$f" | trim_packages > "${f%.xz.raw}.packages"; index "$url" "${f%.xz.raw}.packages"
done

# containers-common of each pinned index
grep -E '^userspace +ubuntu-' "$KERNELS" | while read -r _ profile _ url sum; do
	f=net/$(h "$url").packages
	awk '/^Package: /{p = ($2 == "golang-github-containers-common" || $2 == "containers-common")} p && /^Filename: /{print $2}' "$f" | while read -r fn; do
		pool "https://launchpad.net/ubuntu/+archive/primary/+files/${fn##*/}"
	done
done
sort -u -o index.txt index.txt
rm -f net/*.raw
