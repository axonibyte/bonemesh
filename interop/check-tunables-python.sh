#!/bin/sh
# Python's strict reading of BONEMESH_* values against the shared corpus
# (spec/corpus/tunables.json): what is accepted, the exact value read, and every
# near miss refused.
set -eu
here=$(cd "$(dirname "$0")" && pwd); repo=$(cd "$here/.." && pwd)
exec "$here/python-run.sh" bin/interop_checks.py tunables "$repo/spec/corpus/tunables.json"
