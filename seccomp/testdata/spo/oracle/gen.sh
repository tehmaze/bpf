#!/bin/sh
# Regenerate the *.oci.json goldens of this directory with the Security
# Profiles Operator's own merge code, pinned in oracle/go.mod. The output
# is committed; the tests never run this. Needs network access for the
# module download the first time.
set -eu
cd "$(dirname "$0")"
go mod tidy
go run . -out .. ../*.yaml
