#!/bin/sh
# Downloads the kernel files history.go needs for every release tag into a
# cache directory (default: ./kernel-cache). Usage: fetch.sh [cachedir]
set -eu
cache=${1:-kernel-cache}
tags="v4.19 v4.20"
for i in $(seq 0 19); do tags="$tags v5.$i"; done
for i in $(seq 0 12); do tags="$tags v6.$i"; done
files="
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
"
for t in $tags; do
	for f in $files; do
		out="$cache/$t/$f"
		[ -e "$out" ] || [ -e "$out.missing" ] && continue
		mkdir -p "$(dirname "$out")"
		echo "$t $f"
	done
done | xargs -P 3 -L 1 sh -c '
	out="'"$cache"'/$0/$1"
	code=$(curl -s -o "$out" -w "%{http_code}" "https://raw.githubusercontent.com/torvalds/linux/$0/$1")
	if [ "$code" = 404 ]; then rm -f "$out"; : > "$out.missing"
	elif [ "$code" != 200 ]; then rm -f "$out"; echo "fetch $0 $1: HTTP $code" >&2; exit 1; fi
'
