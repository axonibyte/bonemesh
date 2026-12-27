#!/bin/sh
# JS's strict reading of BONEMESH_* values against the shared corpus
# (spec/corpus/tunables.json): what is accepted, the exact value read, and every
# near miss refused.
set -eu
here=$(cd "$(dirname "$0")" && pwd); repo=$(cd "$here/.." && pwd)
exec node "$repo/js/bin/interop_checks.js" tunables "$repo/spec/corpus/tunables.json"
