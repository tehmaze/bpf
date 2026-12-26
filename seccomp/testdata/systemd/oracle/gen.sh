#!/usr/bin/env bash
# gen.sh produces the goldens of the systemd oracle: for every row of
# releases.tsv it boots the distro's own systemd as init in a privileged
# container, starts each fixture unit of ../units with the sleeper as its
# only process, and dumps the seccomp filters the kernel holds for that
# process with PTRACE_SECCOMP_GET_FILTER (see oraclectl). The reference tool's
# own output is the golden: nothing here is produced by this module's
# compiler.
#
#   ../<dir>/<machine>/INFO                image, kernel, systemd and libseccomp,
#                                          and the build of a row that has one
#   ../<dir>/<machine>/syscall-filter.txt  systemd-analyze syscall-filter
#   ../<dir>/<machine>/<unit>.filters      the dumped filters, oldest first
#
# ../<dir>/INFO and ../<dir>/syscall-filter.txt are the same files from the
# first machine that ran the release (aarch64 for the releases so far). They
# are refreshed only by a run on that machine, so a run on another machine
# leaves them alone.
#
# Run it from anywhere, once per refresh. It needs Docker and network access,
# so it is not part of go generate or the per-push CI:
#
#   seccomp/testdata/systemd/oracle/gen.sh [dir ...]
#
# With arguments only those rows of releases.tsv run. A fixture with a
# "# since: N" or "# until: N" line runs only on the releases from N on, or up
# to N. The goldens carry the machine of the Docker host (aarch64 on Apple
# silicon, x86_64 elsewhere): systemd installs one filter per architecture it
# knows on that machine. The aarch64 goldens are made on a developer machine,
# the x86_64 ones by the systemd-oracle workflow. drift.sh runs this script for
# both trees of goldens and compares; the workflow runs it weekly.
#
# Drop-in mode, for the policy compiler (seccomp/policy/testdata/systemd): with
#
#   SDO_UNITS=DIR SDO_OUT=DIR gen.sh [dir ...]
#
# the fixtures are DIR/<row>/<unit>.<machine>.conf (a drop-in as `bpf-seccomp
# compile --to systemd` writes it) instead of ../units/*.conf. Each is
# installed as a real drop-in (sdo-<unit>.service.d/10-policy.conf) of the
# sleeper unit, dumped as above into SDO_OUT/<row>/<machine>/<unit>.filters,
# and also applied to a one-shot unit that runs `oraclectl probe`: its output,
# the errno of mount, reboot and more as the unit sees them, is
# <unit>.probe, next to a control run without the drop-in (<unit>.control).
#
# MemoryDenyWriteExecute= has no filter to dump where systemd 254 or later runs
# on Linux 6.3 or later: systemd then calls prctl(PR_SET_MDWE) and installs the
# filter only if the kernel refuses that. For a drop-in of that directive alone
# and a process without filters, a one-shot unit under the same drop-in reads
# the setting back with prctl(PR_GET_MDWE). If it is on, the run reports so and
# writes no dump; if not, the unit fails.
#
# SAFETY: this installs ordinary seccomp filters only. It loads no eBPF
# program and runs nothing but the sleeper under the filters.
set -euo pipefail
failed=

here=$(cd "$(dirname "$0")" && pwd)
out=$(cd "$here/.." && pwd)
units="$here/../units"
if [ -n "${SDO_OUT:-}" ]; then
	out=$(cd "$SDO_OUT" && pwd)
	units=$(cd "${SDO_UNITS:?SDO_OUT needs SDO_UNITS}" && pwd)
fi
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
(cd "$root/seccomp/testdata/systemd/oracle/oraclectl" && GOWORK=off CGO_ENABLED=0 GOOS=linux GOARCH=$goarch go build -o "$tmp/oraclectl" .)
(cd "$root/seccomp/testdata/systemd/oracle/oraclectl" && GOWORK=off go run . sleeper "$machine" "$tmp/sleeper")

# mdwe_only reports whether the only directive that drop-in $1 sets is
# MemoryDenyWriteExecute=yes; empty assignments reset a list.
mdwe_only() {
	[ "$(grep -Ev '^(#|\[|[A-Za-z]+=$|$)' "$1")" = "MemoryDenyWriteExecute=yes" ]
}

# mdwe_set runs a one-shot unit under drop-in $3 (of unit $2, in container $1)
# and reports whether the process has PR_MDWE_REFUSE_EXEC_GAIN set.
mdwe_set() {
	{
		printf '[Unit]\nDescription=systemd oracle mdwe %s\n\n[Service]\nType=oneshot\nExecStart=/usr/local/bin/oraclectl mdwe\nStandardOutput=file:/run/sdo-%s.mdwe\n' "$2" "$2"
		cat "$3"
	} | docker exec -i "$1" sh -c "cat > /etc/systemd/system/sdo-$2-mdwe.service"
	docker exec "$1" systemctl daemon-reload
	docker exec "$1" systemctl start "sdo-$2-mdwe.service" &&
		[ "$(docker exec "$1" cat "/run/sdo-$2.mdwe")" = 1 ]
}

want=("$@")

selected() {
	[ ${#want[@]} -eq 0 ] && return 0
	for w in "${want[@]}"; do [ "$w" = "$1" ] && return 0; done
	return 1
}

while IFS=$'\t' read -r dir version family base build; do
	[ -n "$dir" ] || continue
	selected "$dir" || continue
	echo "== $dir (systemd $version, $base)"
	if [ -n "${SDO_OUT:-}" ] && [ ! -d "$units/$dir" ]; then
		echo "   no drop-in fixtures for this row"
		continue
	fi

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

	# The run makes every dump of the machine anew, so one of a unit that is
	# gone, or that systemd no longer starts, does not stay behind.
	mkdir -p "$out/$dir/$machine"
	rm -f "$out/$dir/$machine/"*.filters "$out/$dir/$machine/"*.probe "$out/$dir/$machine/"*.control
	{
		echo "release: $version"
		echo "base: $base"
		echo "machine: $machine"
		echo "kernel: $(docker exec "$ctr" uname -r)"
		echo "systemd: $(docker exec "$ctr" systemctl --version | head -1)"
		echo "libseccomp: $(docker exec "$ctr" sh -c 'dpkg-query -W -f="\${Package} \${Version}\n" libseccomp2 2>/dev/null || rpm -q libseccomp 2>/dev/null || cat /etc/libseccomp-version')"
		echo "os: $(docker exec "$ctr" sh -c '. /etc/os-release; echo "$PRETTY_NAME"')"
		[ -z "${build:-}" ] || echo "build: $build"
	} >"$out/$dir/$machine/INFO"
	if [ -z "${SDO_OUT:-}" ]; then
		# The last comment block lists the calls of the running kernel that
		# no group has: the host's, not the release's, so it is left out.
		docker exec "$ctr" systemd-analyze --no-pager syscall-filter |
			awk '/Unlisted System Calls \(supported by the local kernel/ { done = 1 }
				!done { line[n++] = $0 }
				END { while (n > 0 && line[n-1] == "") n--; for (i = 0; i < n; i++) print line[i] }' \
				>"$out/$dir/$machine/syscall-filter.txt"
	fi
	# The files of the release directory belong to the machine that first
	# ran it.
	if [ ! -f "$out/$dir/INFO" ] || grep -qx "machine: $machine" "$out/$dir/INFO"; then
		cp "$out/$dir/$machine/INFO" "$out/$dir/INFO"
		if [ -z "${SDO_OUT:-}" ]; then
			cp "$out/$dir/$machine/syscall-filter.txt" "$out/$dir/syscall-filter.txt"
		fi
	fi

	if [ -n "${SDO_OUT:-}" ]; then
		confs=("$units/$dir/"*".$machine.conf")
	else
		confs=("$units"/*.conf)
	fi

	for conf in "${confs[@]}"; do
		[ -f "$conf" ] || continue
		unit=$(basename "$conf" .conf)
		unit=${unit%".$machine"}
		since=$(sed -n 's/^# since: *//p' "$conf" | head -1)
		if [ -n "$since" ] && [ "$version" -lt "$since" ]; then
			echo "   skip $unit (needs systemd $since)"
			continue
		fi
		until=$(sed -n 's/^# until: *//p' "$conf" | head -1)
		if [ -n "$until" ] && [ "$version" -gt "$until" ]; then
			echo "   skip $unit (systemd after $until refuses it)"
			continue
		fi

		if [ -n "${SDO_OUT:-}" ]; then
			printf '[Unit]\nDescription=systemd oracle %s\n\n[Service]\nExecStart=/usr/local/bin/sleeper\n' "$unit" |
				docker exec -i "$ctr" sh -c "cat > /etc/systemd/system/sdo-$unit.service"
			docker exec "$ctr" mkdir -p "/etc/systemd/system/sdo-$unit.service.d" "/etc/systemd/system/sdo-$unit-probe.service.d"
			docker exec -i "$ctr" sh -c "cat > /etc/systemd/system/sdo-$unit.service.d/10-policy.conf" <"$conf"
			docker exec -i "$ctr" sh -c "cat > /etc/systemd/system/sdo-$unit-probe.service.d/10-policy.conf" <"$conf"
			printf '[Unit]\nDescription=systemd oracle probe %s\n\n[Service]\nType=oneshot\nExecStart=/usr/local/bin/oraclectl probe\nStandardOutput=file:/run/sdo-%s.probe\n' "$unit" "$unit" |
				docker exec -i "$ctr" sh -c "cat > /etc/systemd/system/sdo-$unit-probe.service"
		else
			{
				printf '[Unit]\nDescription=systemd oracle %s\n\n[Service]\nExecStart=/usr/local/bin/sleeper\n' "$unit"
				cat "$conf"
			} | docker exec -i "$ctr" sh -c "cat > /etc/systemd/system/sdo-$unit.service"
		fi
		docker exec "$ctr" systemctl daemon-reload
		# systemctl start returns before the sleeper has been exec'd, so
		# check the unit is still active a moment later, and retry before
		# giving up on it.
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
		rc=0
		docker exec "$ctr" oraclectl dump "$pid" >"$out/$dir/$machine/$unit.filters" 2>"$tmp/dump.err" || rc=$?
		if [ "$rc" -ne 0 ]; then
			rm -f "$out/$dir/$machine/$unit.filters"
			docker exec "$ctr" systemctl stop "sdo-$unit.service" || true
			# Status 3 of oraclectl dump: the process has no filter.
			if [ "$rc" -eq 3 ] && mdwe_only "$conf" && mdwe_set "$ctr" "$unit" "$conf"; then
				echo "   ok   $unit (no filter: systemd used prctl(PR_SET_MDWE))"
				continue
			fi
			cat "$tmp/dump.err" >&2
			echo "   FAIL $unit: dump failed" >&2
			failed=1
			continue
		fi
		docker exec "$ctr" systemctl stop "sdo-$unit.service"
		if [ -n "${SDO_OUT:-}" ]; then
			if docker exec "$ctr" systemctl start "sdo-$unit-probe.service" &&
				docker exec "$ctr" cat "/run/sdo-$unit.probe" >"$out/$dir/$machine/$unit.probe" &&
				docker exec "$ctr" oraclectl probe >"$out/$dir/$machine/$unit.control"; then
				:
			else
				echo "   FAIL $unit: probe failed" >&2
				failed=1
			fi
		fi
		echo "   ok   $unit ($(grep -c '^filter' "$out/$dir/$machine/$unit.filters") filters)"
	done

	docker rm -f "$ctr" >/dev/null
done < <(grep -v '^#' "$here/releases.tsv")

[ -z "$failed" ] || exit 1
