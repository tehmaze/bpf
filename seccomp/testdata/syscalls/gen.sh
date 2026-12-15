#!/bin/sh
# Regenerates libseccomp.golden: the name -> number table that libseccomp
# v2.5.5 resolves on each architecture of package seccomp, over the union of
# libseccomp's own name list (src/syscalls.csv) and the names in this
# directory's kernel tables. The oracle runs in the pinned container built
# from testdata/seccomp/Dockerfile; docker is needed only here, never by
# go test. Usage: sh seccomp/testdata/syscalls/gen.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
oracle="$here/../../../testdata/seccomp"
export DOCKER_DEFAULT_PLATFORM=linux/arm64
docker build -q -t bpf-seccomp-gen "$oracle" >/dev/null

# Names from the kernel tables (third column) and the ARM private calls.
names=$(cd "$here" && {
	awk '!/^#/ && NF >= 3 {print $3}' syscall_64.tbl syscall_32.tbl arm_syscall.tbl scripts_syscall.tbl
	sed -n 's/^#define __ARM_NR_\([a-z0-9_]*\).*/\1/p' arm_unistd.h
})

printf '%s\n' "$names" | docker run -i --rm -v "$here":/out bpf-seccomp-gen sh -eu -c '
	gcc -O1 -Wall -o /tmp/resolve /out/resolve.c -lseccomp
	{ cat; cut -d, -f1 /src/src/syscalls.csv | tail -n +2; } | sort -u | /tmp/resolve | sort -k1,1 -k2,2
' > "$here/libseccomp.golden"

wc -l "$here/libseccomp.golden"
