#!/bin/sh
# Derive every since table from the Linux sources at every mainline tag of
# testdata/tags.txt (v4.19 on), and regenerate testdata and the Go tables:
#
#   testdata/helpers.txt, prog_types.txt, map_types.txt, attach_types.txt,
#   map_flags.txt, btf_kinds.txt, isa.txt, seccomp_actions.txt,
#   seccomp_flags.txt, limits.txt, syscalls_<arch>.txt, sources.sha256
#
# The sources are fetched into $KERNEL_CACHE (default: a temporary directory;
# keep one to rerun without the network) and are never committed. The output
# is deterministic: a second run, with or without the cache, writes the same
# bytes (sources.sha256 shows when an upstream file changed). Needs curl and
# go. Run from anywhere.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
RAW=https://raw.githubusercontent.com/torvalds/linux

# The tags, oldest first, from testdata/tags.txt, which mksince reads too.
TAGS=$(grep -v '^#' "$HERE/testdata/tags.txt" | tr '\n' ' ')

# Files every tag must have, then the ones that some tags lack (a 404 is
# recorded as FILE.missing).
# kernel/bpf/verifier.c is read for the features that have no uapi constant (at
# the tags of verifierTags() of ../mksince/tags.go) and, with the other
# headers and sources of the second line, for the verifier limits.
REQUIRED="include/uapi/linux/bpf.h include/uapi/linux/btf.h include/uapi/linux/seccomp.h
include/uapi/linux/bpf_common.h include/linux/bpf.h include/linux/filter.h
include/linux/bpf_verifier.h kernel/bpf/verifier.c kernel/bpf/syscall.c"
OPTIONAL="
arch/x86/entry/syscalls/syscall_64.tbl
arch/x86/entry/syscalls/syscall_32.tbl
arch/arm/tools/syscall.tbl
arch/arm/include/uapi/asm/unistd.h
include/uapi/asm-generic/unistd.h
arch/arm64/include/uapi/asm/unistd.h
arch/arm64/include/asm/unistd.h
arch/riscv/include/uapi/asm/unistd.h
arch/riscv/include/asm/unistd.h
arch/riscv/include/uapi/asm/syscalls.h
scripts/syscall.tbl
arch/arm64/kernel/Makefile.syscalls
arch/riscv/kernel/Makefile.syscalls
kernel/bpf/log.c
"

CACHE=${KERNEL_CACHE:-}
if [ -z "$CACHE" ]; then
	CACHE=$(mktemp -d)
	trap 'rm -rf "$CACHE"' EXIT
fi
mkdir -p "$CACHE"

# Everything still to fetch, one "tag path required" per line.
want() {
	for t in $TAGS; do
		for f in $REQUIRED; do echo "$t $f 1"; done
		for f in $OPTIONAL; do echo "$t $f 0"; done
	done
}
want | while read -r t f r; do
	out="$CACHE/$t/$f"
	[ -s "$out" ] || [ -e "$out.missing" ] && continue
	echo "$t $f $r"
done >"$CACHE/.todo" || true
# Six at once: more and the host starts refusing. GNU xargs runs the command
# once even with no input, so an empty list (everything cached) skips it.
if [ -s "$CACHE/.todo" ]; then
xargs -P 6 -L 1 sh -c '
	out="'"$CACHE"'/$0/$1"
	mkdir -p "$(dirname "$out")"
	code=$(curl -s -L --retry 6 --retry-delay 2 --retry-all-errors -o "$out.part" -w "%{http_code}" \
		"'"$RAW"'/$0/$1")
	if [ "$code" = 200 ]; then mv "$out.part" "$out"
	elif [ "$code" = 404 ] && [ "$2" = 0 ]; then rm -f "$out.part"; : >"$out.missing"
	else rm -f "$out.part"; echo "fetch $0 $1: HTTP $code" >&2; exit 1; fi
' <"$CACHE/.todo"
fi
rm -f "$CACHE/.todo"

cd "$HERE"
go run ../mksince derive -cache "$CACHE"
go run ../mksince
