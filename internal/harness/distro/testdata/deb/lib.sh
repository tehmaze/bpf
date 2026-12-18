# Helpers shared by debian/fetch.sh and ubuntu/fetch.sh. Source it after
# "cd" to the directory whose net/ and index.txt are being recorded.

h() { printf '%s' "$1" | shasum -a 256 | cut -c1-16; }

# rec URL EXT: fetches URL politely, prints the path of the raw file.
rec_raw() {
	f=net/$(h "$1").$2.raw
	[ -s "$f" ] || { sleep 1; curl -sSfL --retry 5 --retry-delay 5 -A 'bpf-distro-fixtures' -o "$f" "$1"; }
	printf '%s\n' "$f"
}
index() { printf '%s\t%s\n' "$1" "$2" >> index.txt; }

KEEP='^(systemd|libseccomp2|runc|crun|containers-common|golang-github-containers-common|linux-image-.*-unsigned)$'

trim_packages() {
	awk -v RS= -v keep="$KEEP" '
	{
		n = split($0, lines, "\n"); name = ""; out = ""
		for (i = 1; i <= n; i++) {
			if (lines[i] ~ /^Package: /) name = substr(lines[i], 10)
			if (lines[i] ~ /^(Package|Version|Architecture|Filename|Size|SHA256): /) out = out lines[i] "\n"
		}
		if (name ~ keep) printf "%s\n", out
	}'
}

trim_release() {
	awk '
	/^(Origin|Label|Suite|Version|Codename|Date|Architectures|Components): / { print; next }
	/^SHA256:/ { print; f = 1; next }
	/^[A-Za-z]/ { f = 0 }
	f && $3 ~ /^(main|universe)\/binary-(amd64|all)\/Packages(\.xz)?$/ { print }'
}

