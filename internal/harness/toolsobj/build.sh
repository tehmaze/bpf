#!/bin/sh
# SPDX-License-Identifier: MIT
#
# Compile the BPF objects of public libbpf-based tools, inside a pinned Docker
# image.
#
#   sh internal/harness/toolsobj/build.sh OUTDIR
#
# The sources are fetched and compiled at build time; neither they nor the
# objects are committed, most of them being GPL. See README.md.
#
# The build writes OUTDIR/<project>/<name>.bpf.o, OUTDIR/MANIFEST.tsv and
# OUTDIR/BUILD.txt, and compares the objects with objects.sha256.
#
# Environment overrides:
#   TOOLS_PLATFORM  docker platform for the image (default linux/amd64)
#   TOOLS_PROJECTS  projects to build, separated by spaces (default: all)
#   TOOLS_JOBS      parallel compiles (default: number of CPUs)
set -eu

PROJECTS="bcc libbpf-bootstrap ebpf_exporter xdp-tools tracee falco scx retsnoop bpftool"

# pin PROJECT sets URL, TAG and COMMIT of the source, and LIBBPF, the libbpf
# commit whose headers the project is built against: its submodule, or the
# release that its build fetches.
pin() {
	case $1 in
	bcc)
		URL=https://github.com/iovisor/bcc.git TAG=v0.37.0
		COMMIT=306a2819f73d9525430693e6399d58caf6e12b3b
		LIBBPF=34e3ebf0f062cf81882c51ac95dce720101ca5cc ;;
	libbpf-bootstrap) # no release tags
		URL=https://github.com/libbpf/libbpf-bootstrap.git TAG=master
		COMMIT=0938e0f8b81b6c1d083b1f2dc217f23c4617d3dc
		LIBBPF=dcaac95035044ff7e59bcaa2da4b9ae7f0a78a97 ;;
	ebpf_exporter) # Makefile.libbpf: v1.5.0
		URL=https://github.com/cloudflare/ebpf_exporter.git TAG=v2.5.1
		COMMIT=7c7683867381ddd341e9b2bc8ae9545241cbd340
		LIBBPF=09b9e83102eb8ab9e540d36b4559c55f3bcdb95d ;;
	xdp-tools)
		URL=https://github.com/xdp-project/xdp-tools.git TAG=v1.6.3
		COMMIT=8fbad9f0af621a22aa87ff2520b3735915b1f0fd
		LIBBPF=09b9e83102eb8ab9e540d36b4559c55f3bcdb95d ;;
	tracee)
		URL=https://github.com/aquasecurity/tracee.git TAG=v0.24.1
		COMMIT=b40e7f3f89ade93b7f480b9007ab8aafeb978472
		LIBBPF=b4fa3e39a77fd65574fb5f899486795fc3d89bd9 ;;
	falco) # cmake/modules/libbpf.cmake: v1.3.0
		URL=https://github.com/falcosecurity/libs.git TAG=11.0.1+driver
		COMMIT=cea7e1d4fa6f64d3855a8e37d784088ae4846891
		LIBBPF=20c0a9e3d7e7d4aeb283eae982543c9cacc29477 ;;
	scx) # the C schedulers left sched-ext/scx; no release tags
		URL=https://github.com/sched-ext/scx-c-examples.git TAG=main
		COMMIT=370b1cea95c6bb668d5b9261f069d433142b9986
		LIBBPF=85c0d575a447651bbeb8e2376eacd64c30dce9a6 ;;
	retsnoop)
		URL=https://github.com/anakryiko/retsnoop.git TAG=v0.11
		COMMIT=b92f46537a62296294d2e3e4037915c44803a970
		LIBBPF=3f077472ee7e703b733c2c9ae15ef3f4c13ee25b ;;
	bpftool)
		URL=https://github.com/libbpf/bpftool.git TAG=v7.8.1
		COMMIT=0711105b503c2fd37ac7a219163fb488b3b59d88
		LIBBPF=85c0d575a447651bbeb8e2376eacd64c30dce9a6 ;;
	*)
		echo "build.sh: unknown project $1" >&2
		exit 2 ;;
	esac
}

# vmlinux.h of libbpf/vmlinux.h, the submodule of libbpf-bootstrap.
VMLINUXH_URL=https://github.com/libbpf/vmlinux.h.git
VMLINUXH_COMMIT=991dd4b8dfd8c9d62ce8999521b24f61d9b7fc52

LIBBPF_URL=https://github.com/libbpf/libbpf.git

here=$(CDPATH="" cd -- "$(dirname -- "$0")" && pwd)

if [ "${1:-}" != "__inner" ]; then
	# ---------------------------------------------------------------- host
	if [ $# -ne 1 ]; then
		echo "usage: sh $0 OUTDIR" >&2
		exit 2
	fi
	mkdir -p -- "$1"
	out=$(CDPATH="" cd -- "$1" && pwd)
	platform=${TOOLS_PLATFORM:-linux/amd64}
	tag=tehmaze-bpf-toolsobj:$(cksum <"$here/Dockerfile" | cut -d' ' -f1)
	echo "toolsobj: building image $tag ($platform)"
	docker build --quiet --platform "$platform" -t "$tag" \
		-f "$here/Dockerfile" "$here" >/dev/null
	echo "toolsobj: running the build in $tag, output in $out"
	docker run --rm --platform "$platform" \
		-u "$(id -u):$(id -g)" -e HOME=/tmp \
		-e TOOLS_PROJECTS="${TOOLS_PROJECTS:-}" -e TOOLS_JOBS="${TOOLS_JOBS:-}" \
		-v "$out:/out" -v "$here:/toolsobj:ro" \
		"$tag" sh /toolsobj/build.sh __inner
	exit $?
fi

# ------------------------------------------------------------------ container
OUT=/out
SRC=$OUT/src
WORK=$OUT/work

log() { echo "toolsobj: $*"; }

# fetch DIR URL COMMIT [SPARSE-PATH ...] leaves COMMIT checked out in DIR.
fetch() {
	dir=$1 url=$2 commit=$3
	shift 3
	if [ "$(git -C "$dir" rev-parse HEAD 2>/dev/null || true)" = "$commit" ] &&
		[ -f "$dir/.git/complete" ]; then
		return 0
	fi
	log "fetching $url $commit"
	rm -rf "$dir"
	mkdir -p "$dir"
	git -C "$dir" init -q
	git -C "$dir" remote add origin "$url"
	if [ $# -gt 0 ]; then
		git -C "$dir" sparse-checkout init --no-cone
		git -C "$dir" sparse-checkout set "$@"
	fi
	n=0
	until git -C "$dir" fetch -q --depth 1 --filter=blob:none origin "$commit" &&
		git -C "$dir" checkout -q --detach FETCH_HEAD; do
		n=$((n + 1))
		[ "$n" -lt 4 ] || { log "fetch of $url failed"; return 1; }
		sleep 5
	done
	got=$(git -C "$dir" rev-parse HEAD)
	if [ "$got" != "$commit" ]; then
		log "commit mismatch for $url: got $got, want $commit"
		return 1
	fi
	touch "$dir/.git/complete"
}

# libbpf_headers COMMIT installs the headers of libbpf at COMMIT and sets BPFH
# to the include directory and UAPI to the uapi headers of that commit.
libbpf_headers() {
	dir=$SRC/libbpf-$1
	fetch "$dir" "$LIBBPF_URL" "$1"
	BPFH=$WORK/libbpf-$1
	UAPI=$dir/include/uapi
	if [ ! -f "$BPFH/.done" ]; then
		rm -rf "$BPFH" /tmp/inst
		# Install to the container's own filesystem first: bind mounts from
		# macOS hosts refuse the chmod that install(1) does.
		make -s -C "$dir/src" OBJDIR=/tmp/obj-"$1" DESTDIR=/tmp/inst INCLUDEDIR=/include \
			install_headers >&2
		mkdir -p "$BPFH"
		cp -R /tmp/inst/include/. "$BPFH/"
		touch "$BPFH/.done"
	fi
}

# cc_bpf NAME DIR ARGS... queues the compile of DIR's source, given in ARGS,
# into $P/NAME.bpf.o. The queue runs in run_queue.
cc_bpf() {
	name=$1 dir=$2
	shift 2
	printf '%s\0' "cd '$dir' && if clang $* -o '$OUT/$P/$name.bpf.o.tmp' >'$WORK/logs/$P-$name.log' 2>&1 && llvm-strip -g '$OUT/$P/$name.bpf.o.tmp'; then mv '$OUT/$P/$name.bpf.o.tmp' '$OUT/$P/$name.bpf.o'; else rm -f '$OUT/$P/$name.bpf.o.tmp'; fi; true" >>"$WORK/queue"
	echo "$P $name" >>"$WORK/expected"
}

run_queue() {
	[ -s "$WORK/queue" ] || return 0
	xargs -0 -n 1 -P "${TOOLS_JOBS:-$(nproc)}" sh -c <"$WORK/queue"
	: >"$WORK/queue"
}

build_bcc() {
	fetch "$S" "$URL" "$COMMIT" /libbpf-tools/
	d=$S/libbpf-tools
	for f in "$d"/*.bpf.c; do
		n=$(basename "$f" .bpf.c)
		cpu=
		[ "$n" != softirqs ] || cpu=-mcpu=v3
		cc_bpf "$n" "$d" "-g -O2 -Wall -Werror=undef $cpu -target bpf -D__TARGET_ARCH_x86 -Ix86/ -I$BPFH -I$UAPI $SYSINC -c $n.bpf.c"
	done
}

build_libbpf_bootstrap() {
	fetch "$S" "$URL" "$COMMIT" /examples/c/
	d=$S/examples/c
	for f in "$d"/*.bpf.c; do
		n=$(basename "$f" .bpf.c)
		cc_bpf "$n" "$d" "-g -O2 -target bpf -D__TARGET_ARCH_x86 -I$BPFH -I$UAPI -I$SRC/vmlinux.h/include/x86 $SYSINC -c $n.bpf.c"
	done
}

build_ebpf_exporter() {
	fetch "$S" "$URL" "$COMMIT" /examples/ /include/
	d=$S/examples
	for f in "$d"/*.bpf.c; do
		n=$(basename "$f" .bpf.c)
		cc_bpf "$n" "$d" "-mcpu=v3 -g -O2 -Wall -Werror -D__TARGET_ARCH_x86 $SYSINC -I../include/x86 -I$BPFH -c -target bpf $n.bpf.c"
	done
}

# The flags follow lib/defines.mk and lib/common.mk. The objects are those of
# the XDP_TARGETS of the tools and the XDP_OBJS of libxdp.
build_xdp_tools() {
	fetch "$S" "$URL" "$COMMIT"
	gen=$WORK/xdp-tools
	mkdir -p "$gen"
	m4 -DMAX_DISPATCHER_ACTIONS=10 "$S/lib/libxdp/xdp-dispatcher.c.in" >"$gen/xdp-dispatcher.c"
	# configure finds these functions in libbpf v1.5.0 and defines HAVE_*.
	have=
	for f in PERF_BUFFER__CONSUME BTF__LOAD_FROM_KERNEL_BY_ID BTF__TYPE_CNT \
		BPF_OBJECT__NEXT_MAP BPF_OBJECT__NEXT_PROGRAM BPF_PROGRAM__INSN_CNT \
		BPF_PROGRAM__TYPE BPF_PROGRAM__FLAGS BPF_PROGRAM__EXPECTED_ATTACH_TYPE \
		BPF_MAP_CREATE PERF_BUFFER__NEW_RAW BPF_XDP_ATTACH BPF_MAP__SET_AUTOCREATE \
		BPF_PROG_TEST_RUN_OPTS BPF_XDP_QUERY; do
		have="$have -DHAVE_LIBBPF_$f"
	done
	flags="$have -target bpf -Wall -Wno-unused-value -Wno-pointer-sign \
 -Wno-compare-distinct-pointer-types -Wno-visibility -Werror -fno-stack-protector \
 -DMAX_DISPATCHER_ACTIONS=10 -DDEBUG -D_LARGEFILE64_SOURCE -D_FILE_OFFSET_BITS=64 \
 -DBPF_DIR_MNT=\\\"/sys/fs/bpf\\\" -DBPF_OBJECT_PATH=\\\"/usr/local/lib/bpf\\\" -DRUNDIR=\\\"/run\\\" \
 -I$S/headers -I$S/lib/util -I$BPFH -I/usr/include/x86_64-linux-gnu -O2 -c -g"
	cc_bpf xdp-dispatcher "$S/lib/libxdp" "$flags $gen/xdp-dispatcher.c"
	for n in xsk_def_xdp_prog xsk_def_xdp_prog_5.3; do
		cc_bpf "$n" "$S/lib/libxdp" "$flags $n.c"
	done
	for tool in "$S"/xdp-*/; do
		targets=$(sed -e ':a' -e '/\\$/{N;s/\\\n//;ba}' "$tool/Makefile" |
			sed -n 's/^XDP_TARGETS[[:space:]]*:\{0,1\}=//p')
		for t in $targets; do
			cc_bpf "${t%.bpf}" "${tool%/}" "$flags $t.c"
		done
	done
}

build_tracee() {
	fetch "$S" "$URL" "$COMMIT" /pkg/ebpf/c/
	flags="-D__TARGET_ARCH_x86 -D__BPF_TRACING__ -I$BPFH -I$UAPI -I/usr/include/x86_64-linux-gnu -I./pkg/ebpf/c/ -target bpf -O2 -g -mcpu=v2"
	cc_bpf tracee "$S" "-DCORE -DCOMMON_BUILD $flags -c pkg/ebpf/c/tracee.bpf.c"
	for n in kprobe_check lsm_check; do
		cc_bpf "$n" "$S" "$flags -c pkg/ebpf/c/lsmsupport/$n.bpf.c"
	done
}

# The flags follow driver/modern_bpf/CMakeLists.txt. One object holds all the
# programs, linked with bpftool as there.
build_falco() {
	fetch "$S" "$URL" "$COMMIT" /driver/
	d=$S/driver
	version() { sed -n 1p "$d/$1_VERSION" | tr . ' '; }
	read -r amaj amin apat <<V
$(version API)
V
	read -r smaj smin spat <<V
$(version SCHEMA)
V
	sed -e "s/\${PPM_API_CURRENT_VERSION_MAJOR}/$amaj/" \
		-e "s/\${PPM_API_CURRENT_VERSION_MINOR}/$amin/" \
		-e "s/\${PPM_API_CURRENT_VERSION_PATCH}/$apat/" \
		-e "s/\${PPM_SCHEMA_CURRENT_VERSION_MAJOR}/$smaj/" \
		-e "s/\${PPM_SCHEMA_CURRENT_VERSION_MINOR}/$smin/" \
		-e "s/\${PPM_SCHEMA_CURRENT_VERSION_PATCH}/$spat/" \
		-e "s/\${DRIVER_VERSION}/$TAG/" -e "s/\${DRIVER_NAME}/scap/" \
		-e "s/\${DRIVER_DEVICE_NAME}/scap/" -e "s/\${GIT_COMMIT}/$COMMIT/" \
		"$d/driver_config.h.in" >"$d/driver_config.h"
	parts=$WORK/falco
	rm -rf "$parts"
	mkdir -p "$parts"
	find "$d/modern_bpf" -name '*.bpf.c' | sort | while read -r f; do
		n=$(basename "$f" .bpf.c)
		printf '%s\0' "cd '$d/modern_bpf' && clang -g -O2 -target bpf -D____ -D__TARGET_ARCH_x86 -D__USE_VMLINUX__ -I$BPFH -I$d/modern_bpf -I$S $SYSINC -c '$f' -o '$parts/$n.bpf.o' >'$WORK/logs/falco-$n.log' 2>&1; true" >>"$WORK/queue"
	done
	run_queue
	echo "falco bpf_probe" >>"$WORK/expected"
	want=$(find "$d/modern_bpf" -name '*.bpf.c' | wc -l)
	got=$(find "$parts" -name '*.bpf.o' | wc -l)
	if [ "$want" != "$got" ]; then
		grep -h -m1 'error' "$WORK"/logs/falco-*.log >"$WORK/logs/falco-bpf_probe.log" || true
		log "falco: compiled $got of $want sources, not linking"
		return 0
	fi
	# shellcheck disable=SC2046
	bpftool gen object "$OUT/falco/bpf_probe.bpf.o" $(find "$parts" -name '*.bpf.o' | LC_ALL=C sort) \
		>"$WORK/logs/falco-bpf_probe.log" 2>&1 || rm -f "$OUT/falco/bpf_probe.bpf.o"
}

build_scx() {
	fetch "$S" "$URL" "$COMMIT"
	d=$S/scheds/c
	i=$S/scheds/include
	v=$S/scheds/vmlinux
	for f in "$d"/*.bpf.c; do
		n=$(basename "$f" .bpf.c)
		cc_bpf "$n" "$d" "-g -O2 -Wall -Wno-compare-distinct-pointer-types -D__TARGET_ARCH_x86 -mcpu=v3 -mlittle-endian -target bpf -I$i -I$i/bpf-compat -I$i/lib -I$v -I$v/arch/x86 -I$BPFH -c $n.bpf.c"
	done
}

# retsnoop loads retsnoop.bpf.o and mass_attach.bpf.o as one object: its
# skeleton links them with bpftool, as here.
build_retsnoop() {
	fetch "$S" "$URL" "$COMMIT" /src/
	d=$S/src
	for f in "$d"/*.bpf.c; do
		n=$(basename "$f" .bpf.c)
		cc_bpf "$n" "$d" "-g -O2 -target bpf -D__TARGET_ARCH_x86 -Ix86 -I$BPFH $SYSINC -c $n.bpf.c"
	done
	run_queue
	o=$OUT/retsnoop
	mv "$o/retsnoop.bpf.o" "$WORK/retsnoop-maps.o"
	mv "$o/mass_attach.bpf.o" "$WORK/retsnoop-attach.o"
	bpftool gen object "$o/retsnoop.bpf.o" "$WORK/retsnoop-maps.o" "$WORK/retsnoop-attach.o" \
		>"$WORK/logs/retsnoop-retsnoop.log" 2>&1 || rm -f "$o/retsnoop.bpf.o"
	sed -i '/^retsnoop mass_attach$/d' "$WORK/expected"
}

# bpftool generates vmlinux.h from the running kernel; the pinned one of
# libbpf/vmlinux.h stands in for it.
build_bpftool() {
	fetch "$S" "$URL" "$COMMIT"
	gen=$WORK/bpftool
	mkdir -p "$gen"
	cp "$SRC/vmlinux.h/include/x86/vmlinux.h" "$gen/vmlinux.h"
	for n in pid_iter profiler; do
		cc_bpf "$n" "$S/src" "-Wno-microsoft-anon-tag -fms-extensions -I$gen -I$S/include/uapi/ -I$BPFH -g -O2 -Wall -fno-stack-protector --target=bpf -c skeleton/$n.bpf.c"
	done
}

mkdir -p "$SRC" "$WORK/logs"
: >"$WORK/queue"
: >"$WORK/expected"
rm -f "$WORK"/logs/*

SYSINC=$(clang -v -E - </dev/null 2>&1 |
	sed -n '/<...> search starts here:/,/End of search list./{ s| \(/.*\)|-idirafter \1|p }' |
	tr '\n' ' ')
fetch "$SRC/vmlinux.h" "$VMLINUXH_URL" "$VMLINUXH_COMMIT" /include/x86/

selected=${TOOLS_PROJECTS:-$PROJECTS}
for P in $selected; do
	pin "$P"
	log "building $P $TAG ($COMMIT)"
	rm -rf "${OUT:?}/$P"
	mkdir -p "$OUT/$P"
	libbpf_headers "$LIBBPF"
	S=$SRC/$P
	"build_$(echo "$P" | tr - _)"
	run_queue
done

# MANIFEST.tsv, BUILD.txt and objects.sha256, free of timestamps so that two
# builds compare equal. They cover the projects built by this run.
: >"$OUT/MANIFEST.tsv"
{
	echo "# $(clang --version | sed -n 1p)"
	echo "# $(bpftool version | sed -n 1p)"
	while read -r p n; do
		if [ -f "$OUT/$p/$n.bpf.o" ]; then
			pin "$p"
			sum=$(sha256sum "$OUT/$p/$n.bpf.o" | cut -d' ' -f1)
			printf '%s\t%s\t%s\t%s\t%s\n' "$p" "$TAG" "$COMMIT" "$n.bpf.o" "$sum" >>"$OUT/MANIFEST.tsv"
			echo "ok $p $n"
		else
			echo "fail $p $n $(grep -m1 error "$WORK/logs/$p-$n.log" 2>/dev/null | tr -s '\t ' ' ' | cut -c1-200)"
		fi
	done <"$WORK/expected"
} >"$OUT/BUILD.txt"
awk -F'\t' '{ print $5 "  " $1 "/" $4 }' "$OUT/MANIFEST.tsv" | LC_ALL=C sort -k2 >"$OUT/objects.sha256"

ok=$(grep -c '^ok ' "$OUT/BUILD.txt" || true)
total=$(grep -c '^\(ok\|fail\) ' "$OUT/BUILD.txt" || true)
log "compiled $ok of $total objects; see $OUT/BUILD.txt"

list=/toolsobj/objects.sha256
[ -f "$list" ] || { log "no objects.sha256 to compare with"; exit 0; }
for P in $selected; do
	grep "  $P/" "$list" || true
done | LC_ALL=C sort -k2 >"$WORK/want.sha256"
if diff "$WORK/want.sha256" "$OUT/objects.sha256"; then
	log "objects match objects.sha256"
else
	log "objects differ from objects.sha256"
	exit 1
fi
