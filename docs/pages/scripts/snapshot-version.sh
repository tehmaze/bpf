#!/bin/sh
# snapshot-version.sh VERSION [REF]
#
# Freezes the documentation of git ref REF as version VERSION of the site.
# Without REF it freezes the working tree, uncommitted changes included, so a
# release can update its pages and snapshot them before one commit:
#
#   versioned_docs/version-VERSION/          the pages of docs/pages/docs
#   versioned_sidebars/version-VERSION-sidebars.json
#                                            docs/pages/sidebars.js, as JSON
#   versioned_examples/version-VERSION/examples/
#                                            the example files of docs/pages/examples
#   versioned_examples/version-VERSION/_docexamples/
#                                            the Go programs of internal/docexamples
#   versions.json                            VERSION added at the front
#
# The pages import their examples from docs/pages/examples and
# internal/docexamples. A snapshot points those imports at its own copies, so
# an old version keeps showing the examples of its release. The Go programs go
# into a directory that starts with "_", which the go command skips: they are
# frozen text, not tests of the current code.
#
# Run from the repository root (make docs-version VERSION=x.y.z [REF=...]).

set -eu

version=${1:?usage: snapshot-version.sh VERSION [REF]}
ref=${2:-}

case $version in
*[!0-9.]* | .* | *. | '') echo "version must look like 1.2.3, not \"$version\"" >&2; exit 2 ;;
esac

site=docs/pages
docs=$site/versioned_docs/version-$version
sidebar=$site/versioned_sidebars/version-$version-sidebars.json
examples=$site/versioned_examples/version-$version

if [ -e "$docs" ]; then
	echo "$docs exists: version $version is already snapshotted" >&2
	exit 1
fi
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
if [ -n "$ref" ]; then
	git rev-parse --verify --quiet "$ref^{commit}" >/dev/null || { echo "unknown ref $ref" >&2; exit 2; }
	# Refs from before the site moved to docs/pages keep it in website.
	src=$site
	git cat-file -e "$ref:$src/sidebars.js" 2>/dev/null || src=website
	git archive "$ref" "$src/docs" "$src/examples" "$src/sidebars.js" internal/docexamples | tar -x -C "$tmp"
else
	src=$site
	mkdir -p "$tmp/$src" "$tmp/internal"
	cp -R "$src/docs" "$src/examples" "$src/sidebars.js" "$tmp/$src/"
	cp -R internal/docexamples "$tmp/internal/"
fi

mkdir -p "$docs" "$examples" "$(dirname "$sidebar")"
cp -R "$tmp/$src/docs/." "$docs/"
cp -R "$tmp/$src/examples" "$examples/examples"
cp -R "$tmp/internal/docexamples" "$examples/_docexamples"

# Point the imports of the frozen pages at the frozen examples, so an old
# version keeps showing the examples of its release.
find "$docs" -name '*.mdx' -o -name '*.md' | while read -r page; do
	sed -e "s|@site/examples/|@site/versioned_examples/version-$version/examples/|g" \
		-e "s|@site/\\(\\.\\./\\)\\{1,2\\}internal/docexamples/|@site/versioned_examples/version-$version/_docexamples/|g" \
		"$page" >"$page.tmp"
	# A page from before the site moved to docs/pages reaches the rest of the
	# repository through @site/../; one directory deeper now, it needs
	# @site/../../. A page from the current tree already has that depth, so its
	# @site/../ imports stay as they are.
	if [ "$src" = website ]; then
		sed "s|@site/\\.\\./\\([^.]\\)|@site/../../\\1|g" "$page.tmp" >"$page.tmp2"
		mv "$page.tmp2" "$page.tmp"
	fi
	mv "$page.tmp" "$page"
done

# sidebars.js is a module; the versioned sidebar is its default export as JSON.
node --input-type=module -e '
const m = await import(process.argv[1]);
process.stdout.write(JSON.stringify(m.default, null, 2) + "\n");
' "file://$tmp/$src/sidebars.js" >"$sidebar"

node --input-type=module -e '
import fs from "node:fs";
const [file, version] = process.argv.slice(1);
const versions = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, "utf8")) : [];
if (versions.includes(version)) throw new Error(`${version} is already in ${file}`);
fs.writeFileSync(file, JSON.stringify([version, ...versions], null, 2) + "\n");
' "$site/versions.json" "$version"

echo "snapshotted ${ref:-the working tree} as version $version"
