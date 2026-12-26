#!/bin/sh
# sign-release.sh TAG
#
# Signs the checksum files of the GitHub release TAG, vX.Y.Z or
# tetragon/vX.Y.Z, with the SSH key in
# user.signingkey (git config), through the SSH agent, and uploads
# SHA256SUMS.sig and SHA3-256SUMS.sig to the release. The release workflow
# builds the binaries and cannot reach that key, so this runs on the machine
# that has it, after the workflow has published the release.
#
# Before signing it downloads the release and checks that every binary
# matches both checksum files and has a build provenance attestation from
# this repository, so the signature covers only binaries that CI built.
# NO_ATTESTATION=1 skips the last check, for releases made before
# attestations.
#
# The signatures verify against .github/allowed_signers:
#
#   ssh-keygen -Y verify -f allowed_signers -I bpf.maze.io -n file \
#     -s SHA256SUMS.sig < SHA256SUMS

set -eu

tag=${1:?usage: sign-release.sh TAG}
# shellcheck source-path=SCRIPTDIR source=lib/release-tag.sh
. "$(dirname "$0")/lib/release-tag.sh"
release_tag "$tag"
repo=tehmaze/bpf
key=$(git config --get user.signingkey) || { echo "sign-release: set git config user.signingkey" >&2; exit 2; }
key=$(eval echo "$key")
signers=$(pwd)/.github/allowed_signers

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
gh release download "$tag" --repo "$repo" --dir "$work" --pattern "$release_command-*" --pattern SHA256SUMS --pattern SHA3-256SUMS
cd "$work"

if command -v sha256sum >/dev/null; then sha256sum --check --quiet SHA256SUMS; else shasum -a 256 --check --quiet SHA256SUMS; fi
while read -r sum file; do
	if openssl dgst -sha3-256 /dev/null >/dev/null 2>&1; then
		got=$(openssl dgst -sha3-256 -r "$file")
		got=${got%% *}
	else
		got=$(python3 -c 'import hashlib, sys; print(hashlib.sha3_256(open(sys.argv[1], "rb").read()).hexdigest())' "$file")
	fi
	[ "$got" = "$sum" ] || { echo "sign-release: SHA3-256 of $file does not match" >&2; exit 1; }
done <SHA3-256SUMS
echo "checksums match"

if [ "${NO_ATTESTATION:-}" != 1 ]; then
	for f in "$release_command"-*; do
		gh attestation verify "$f" --repo "$repo" >/dev/null
	done
	echo "attestations verified"
fi

for f in SHA256SUMS SHA3-256SUMS; do
	ssh-keygen -q -Y sign -f "$key" -n file "$f"
	ssh-keygen -q -Y verify -f "$signers" -I bpf.maze.io -n file -s "$f.sig" <"$f"
done
gh release upload "$tag" --repo "$repo" SHA256SUMS.sig SHA3-256SUMS.sig
echo "signed $tag"
