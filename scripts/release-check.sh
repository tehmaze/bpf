#!/bin/sh
# release-check.sh TAG
#
# Checks that the tree is ready to be tagged TAG, vX.Y.Z for the library or
# tetragon/vX.Y.Z for the Tetragon module, and prints the release notes (the
# changelog section of the version) on success. make release-check runs it
# before a tag is made, and the release workflow runs it again on the tagged
# commit, so a tag that skipped a step publishes nothing. Only the notes go to
# stdout.
#
# The checks for both modules:
#
#   - The changelog of the module has a section "## [VERSION] - YYYY-MM-DD"
#     with entries.
#   - Its go.mod has no replace or exclude directive: go install refuses a
#     command from a module that has one.
#
# For the library:
#
#   - The documentation site has version VERSION, first in versions.json
#     (make docs-version VERSION=...).
#   - The current docs pin this release: `@vVERSION` in the getting started
#     page of seccomp and BPF_REF: vVERSION in the example CI workflow.
#   - No page says that the module has no release.
#   - The tetragon module builds against this tree and passes its tests.
#
# For the Tetragon module:
#
#   - It builds and passes its tests against the library version that its
#     go.mod requires (make -C tetragon consumer-check).
#
# Run from the repository root.

set -eu

tag=${1:?usage: release-check.sh TAG}
# shellcheck source-path=SCRIPTDIR source=lib/release-tag.sh
. "$(dirname "$0")/lib/release-tag.sh"
release_tag "$tag"
version=$release_version
fail=0

err() {
	echo "release-check: $*" >&2
	fail=1
}

# The changelog section of the release, up to the next section.
notes=$(awk -v v="$version" '
	$0 ~ "^## \\[" v "\\] - [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]$" { on = 1; next }
	on && /^## \[/ { exit }
	on { print }
' "$release_changelog")
if [ -z "$(printf '%s' "$notes" | tr -d '[:space:]')" ]; then
	err "$release_changelog has no section \"## [$version] - YYYY-MM-DD\" with entries"
fi

if grep -qE '^[[:space:]]*(replace|exclude)[[:space:](]' "$release_dir/go.mod"; then
	err "$release_dir/go.mod has a replace or exclude directive"
fi

# check_library runs the checks of the library's own releases.
check_library() {
	first=$(sed -n 's/^ *"\([^"]*\)".*/\1/p' docs/pages/versions.json 2>/dev/null | head -n 1)
	if [ "$first" != "$version" ]; then
		err "docs/pages/versions.json starts with \"$first\", not \"$version\": run make docs-version VERSION=$version"
	fi
	if [ ! -d "docs/pages/versioned_docs/version-$version" ]; then
		err "docs/pages/versioned_docs/version-$version is missing: run make docs-version VERSION=$version"
	fi

	if ! grep -q "\`@$tag\`" docs/pages/docs/seccomp/getting-started.mdx; then
		err "docs/pages/docs/seccomp/getting-started.mdx does not name \`@$tag\`"
	fi
	if ! grep -q "BPF_REF: $tag\$" docs/pages/examples/testing/seccomp-workflow.yml; then
		err "docs/pages/examples/testing/seccomp-workflow.yml does not set BPF_REF: $tag"
	fi
	if [ -d "docs/pages/versioned_docs/version-$version" ] &&
		! grep -q "\`@$tag\`" "docs/pages/versioned_docs/version-$version/seccomp/getting-started.mdx"; then
		err "the $version snapshot was made before the pins were updated: remove it and run make docs-version again"
	fi

	stale=$(grep -rlE 'no tagged release|has no release' docs/pages/docs README.md docs/*.md 2>/dev/null || true)
	if [ -n "$stale" ]; then
		err "these files still say there is no release: $stale"
	fi

	# The workspace makes the tetragon module use this tree instead of the
	# release it requires; the library must not be released while it breaks it.
	if ! (export GOWORK="$PWD/go.work" && cd tetragon && go build ./... && go test ./...) >&2; then
		err "the tetragon module does not build and pass its tests with this tree"
	fi
}

case $release_dir in
.) check_library ;;
tetragon)
	if ! make -C tetragon consumer-check >&2; then
		err "the tetragon module does not work with the library version it requires"
	fi
	;;
esac

if [ "$fail" -ne 0 ]; then
	exit 1
fi
printf '%s\n' "$notes"
