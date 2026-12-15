#!/usr/bin/env bash
# gen.sh produces the goldens of the systemd oracle: for every row of
# releases.tsv it boots the distro's own systemd as init in a privileged
# container, starts each fixture unit of ../units with the sleeper as its
# only process, and dumps the seccomp filters the kernel holds for that
# process with PTRACE_SECCOMP_GET_FILTER (see oraclectl). The reference tool's
# own output is the golden: nothing here is produced by this module's
# compiler.
#
#   ../<dir>/INFO                    image, systemd and libseccomp versions
#   ../<dir>/syscall-filter.txt      systemd-analyze syscall-filter
#   ../<dir>/<machine>/<unit>.filters  the dumped filters, newest first
#
# Run it from anywhere, once per refresh; it is not part of go generate or CI
# because it needs Docker and network access:
#
#   seccomp/testdata/systemd/oracle/gen.sh [dir ...]
#
# With arguments only those rows of releases.tsv run. The goldens carry the
# machine of the Docker host (aarch64 on Apple silicon, x86_64 elsewhere):
# systemd installs one filter per architecture it knows on that machine.
#
# SAFETY: this installs ordinary seccomp filters only. It loads no eBPF
# program and runs nothing but the sleeper under the filters.
set -euo pipefail
failed=

here=$(cd "$(dirname "$0")" && pwd)
out=$(cd "$here/.." && pwd)
root=$(cd "$here/../../../.." && pwd)

machine=$(docker info --format '{{.Architecture}}')
case "$machine" in
aarch64 | arm64) machine=aarch64 goarch=arm64 ;;
x86_64 | amd64) machine=x86_64 goarch=amd64 ;;
*) echo "unsupported docker host architecture $machine" >&2; exit 1 ;;
esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# The helper is static, so it runs in every distro image.
(cd "$root" && CGO_ENABLED=0 GOOS=linux GOARCH=$goarch go build -o "$tmp/oraclectl" ./seccomp/testdata/systemd/oracle/oraclectl)
(cd "$root" && go run ./seccomp/testdata/systemd/oracle/oraclectl sleeper "$machine" "$tmp/sleeper")

want=("$@")

selected() {
	[ ${#want[@]} -eq 0 ] && return 0
	for w in "${want[@]}"; do [ "$w" = "$1" ] && return 0; done
	return 1
}

while IFS=$'\t' read -r dir version family base; do
	[ -n "$dir" ] || continue
	selected "$dir" || continue
	echo "== $dir (systemd $version, $base)"

	img="sdo-$dir"
	ctr="sdo-$dir"
	docker rm -f "$ctr" >/dev/null 2>&1 || true
	docker build -q -f "$here/Dockerfile.$family" --build-arg "BASE=$base" -t "$img" "$here" >/dev/null
	docker run -d --name "$ctr" --privileged --cgroupns=host \
		-v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock "$img" >/dev/null
	# shellcheck disable=SC2064
	trap "docker rm -f $ctr >/dev/null 2>&1 || true; rm -rf '$tmp'" EXIT

	for _ in $(seq 60); do
		state=$(docker exec "$ctr" systemctl is-system-running 2>/dev/null || true)
		case "$state" in running | degraded) break ;; esac
		sleep 1
	done

	docker cp "$tmp/oraclectl" "$ctr:/usr/local/bin/oraclectl"
	docker cp "$tmp/sleeper" "$ctr:/usr/local/bin/sleeper"

	mkdir -p "$out/$dir/$machine"
	{
		echo "release: $version"
		echo "base: $base"
		echo "machine: $machine"
		echo "kernel: $(docker exec "$ctr" uname -r)"
		echo "systemd: $(docker exec "$ctr" systemctl --version | head -1)"
		echo "libseccomp: $(docker exec "$ctr" sh -c 'dpkg-query -W -f="\${Package} \${Version}\n" libseccomp2 2>/dev/null || rpm -q libseccomp')"
		echo "os: $(docker exec "$ctr" sh -c '. /etc/os-release; echo "$PRETTY_NAME"')"
	} >"$out/$dir/INFO"
	docker exec "$ctr" systemd-analyze --no-pager syscall-filter >"$out/$dir/syscall-filter.txt"

	for conf in "$here"/../units/*.conf; do
		unit=$(basename "$conf" .conf)
		since=$(sed -n 's/^# since: *//p' "$conf" | head -1)
		if [ -n "$since" ] && [ "$version" -lt "$since" ]; then
			echo "   skip $unit (needs systemd $since)"
			continue
		fi

		{
			printf '[Unit]\nDescription=systemd oracle %s\n\n[Service]\nExecStart=/usr/local/bin/sleeper\n' "$unit"
			cat "$conf"
		} | docker exec -i "$ctr" sh -c "cat > /etc/systemd/system/sdo-$unit.service"
		docker exec "$ctr" systemctl daemon-reload
		# systemctl start returns before the sleeper has been exec'd, and the
		# first start after boot sometimes fails with "Failed to apply system
		# call filters: Permission denied" (seen on systemd 255 to 257, then
		# only on the first unit). So check the unit is still active a moment
		# later and retry before giving up on it.
		ok=
		for _ in 1 2 3 4; do
			docker exec "$ctr" systemctl reset-failed >/dev/null 2>&1 || true
			docker exec "$ctr" systemctl start "sdo-$unit.service" 2>/dev/null || true
			sleep 0.5
			if docker exec "$ctr" systemctl is-active --quiet "sdo-$unit.service"; then ok=1; break; fi
		done
		if [ -z "$ok" ]; then
			echo "   FAIL $unit: unit did not start" >&2
			docker exec "$ctr" journalctl -u "sdo-$unit.service" --no-pager -n 5 >&2 || true
			failed=1
			continue
		fi
		pid=$(docker exec "$ctr" systemctl show -p MainPID --value "sdo-$unit.service")
		if ! docker exec "$ctr" oraclectl dump "$pid" >"$out/$dir/$machine/$unit.filters"; then
			echo "   FAIL $unit: dump failed" >&2
			rm -f "$out/$dir/$machine/$unit.filters"
			failed=1
			docker exec "$ctr" systemctl stop "sdo-$unit.service" || true
			continue
		fi
		docker exec "$ctr" systemctl stop "sdo-$unit.service"
		echo "   ok   $unit ($(grep -c '^filter' "$out/$dir/$machine/$unit.filters") filters)"
	done

	docker rm -f "$ctr" >/dev/null
done < <(grep -v '^#' "$here/releases.tsv")

[ -z "$failed" ] || exit 1
