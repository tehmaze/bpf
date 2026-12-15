#!/bin/sh
# Derive the two fixtures of the kernel version tests of package ebpf:
#
#   bcc_helpers.txt  name version            bcc's docs/kernel-versions.md
#   skf_ad_v4.19.txt name value              SKF_AD_* of linux/filter.h at v4.19
#
# The version tables themselves (helpers, instruction set features) live in
# internal/since, whose gen.sh derives them. Needs curl, sed and sort.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
RAW=https://raw.githubusercontent.com/torvalds/linux
BCC_SHA=f6b1a9e30d72aa0d7d799e21cf897f0dda095fc6

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
curl -sfL --retry 6 --retry-delay 2 --retry-all-errors -o "$TMP/filter.h" "$RAW/v4.19/include/uapi/linux/filter.h"
curl -sfL --retry 6 --retry-delay 2 --retry-all-errors -o "$TMP/kernel-versions.md" \
	"https://raw.githubusercontent.com/iovisor/bcc/$BCC_SHA/docs/kernel-versions.md"

# bcc_helpers.txt: the helper table of docs/kernel-versions.md.
sed -n '/^## Helpers/,/^## Program Types/p' "$TMP/kernel-versions.md" |
	sed -n 's/^`BPF_FUNC_\([a-z0-9_]*\)()` *| *\([0-9.]*\) *|.*/\1 \2/p' |
	LC_ALL=C sort >"$HERE/bcc_helpers.txt"

# skf_ad_v4.19.txt: the ancillary load numbers at v4.19.
sed -n 's/^#define[[:space:]]\(SKF_AD_[A-Z_]*\)[[:space:]]*\([0-9]*\)[[:space:]]*$/\1 \2/p' \
	"$TMP/filter.h" >"$HERE/skf_ad_v4.19.txt"

echo "wrote bcc_helpers.txt, skf_ad_v4.19.txt"
