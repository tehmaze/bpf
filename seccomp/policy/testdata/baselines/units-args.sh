#!/bin/sh
# Collects the argument-filtering directives (RestrictAddressFamilies=,
# RestrictNamespaces=, LockPersonality=, MemoryDenyWriteExecute=,
# RestrictSUIDSGID= and RestrictRealtime=) of the unit files that network
# daemons ship, from the packages of Debian 13, Ubuntu 24.04, Fedora 43 and
# AlmaLinux 9 (a RHEL clone): the evidence for the argument rules of the
# baseline (arg-rules.tsv). Same packages and layout as units.sh, which does
# the same for SystemCallFilter=. Needs docker and network access; the tests
# never run it. The output is units-args.raw.txt, one line per directive:
#   distro<TAB>package<TAB>unit<TAB>directive
# preceded by "# image" lines with the image IDs and "# package" lines
# with the package versions that were read.
# Usage: sh seccomp/policy/testdata/baselines/units-args.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out="$here/units-args.raw.txt"
: > "$out"

debs="nginx apache2 openssh-server bind9 postfix dovecot-core haproxy unbound chrony exim4-daemon-light avahi-daemon squid lighttpd tor knot nsd redis-server memcached rsyslog fail2ban openvpn strongswan-starter prometheus-node-exporter systemd-timesyncd mosquitto varnish"
rpms="nginx httpd openssh-server bind postfix dovecot haproxy unbound chrony exim avahi squid lighttpd tor knot nsd redis memcached rsyslog fail2ban openvpn strongswan mosquitto varnish"

for img in debian:13 ubuntu:24.04; do
	docker pull -q "$img" >/dev/null
	echo "# image $img $(docker image inspect --format '{{.Id}}' "$img")" >> "$out"
	docker run --rm "$img" sh -eu -c '
		apt-get update -qq >/dev/null
		mkdir /w && cd /w
		for p in '"$debs"'; do apt-get download "$p" >/dev/null 2>&1 || continue; done
		for d in *.deb; do
			dpkg-deb -x "$d" x/
			echo "# package '"${img%%:*}"' $(dpkg-deb -f "$d" Package) $(dpkg-deb -f "$d" Version)"
		done
		cd x
		find . -name "*.service" -o -name "*.socket" | while read -r f; do
			pkg=$(basename "$f")
			sed -nE "s#^((RestrictAddressFamilies|RestrictNamespaces|LockPersonality|MemoryDenyWriteExecute|RestrictSUIDSGID|RestrictRealtime)=.*)#'"${img%%:*}"'\t-\t$pkg\t\1#p" "$f" 2>/dev/null || true
		done
	' >> "$out"
done

for img in fedora:43 almalinux:9; do
	docker pull -q "$img" >/dev/null
	echo "# image $img $(docker image inspect --format '{{.Id}}' "$img")" >> "$out"
	docker run --rm "$img" sh -eu -c '
		dnf -q -y install dnf-plugins-core cpio >/dev/null 2>&1 || true
		mkdir /w && cd /w
		for p in '"$rpms"'; do dnf -q download "$p" >/dev/null 2>&1 || continue; done
		for r in *.rpm; do
			rpm2cpio "$r" | cpio -idmu 2>/dev/null
			echo "# package '"${img%%:*}"' $(rpm -qp --qf "%{NAME} %{VERSION}-%{RELEASE}" "$r" 2>/dev/null)"
		done
		find . -name "*.service" -o -name "*.socket" | while read -r f; do
			pkg=$(basename "$f")
			sed -nE "s#^((RestrictAddressFamilies|RestrictNamespaces|LockPersonality|MemoryDenyWriteExecute|RestrictSUIDSGID|RestrictRealtime)=.*)#'"${img%%:*}"'\t-\t$pkg\t\1#p" "$f" 2>/dev/null || true
		done
	' >> "$out"
done
sort -s -k1,1 "$out" -o "$out.tmp" && mv "$out.tmp" "$out"
