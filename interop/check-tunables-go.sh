#!/bin/sh
# Go reading of BONEMESH_* values against the shared corpus
# (spec/corpus/tunables.json): exactly the inputs accepted, exactly the value read.
set -eu
here=$(cd "$(dirname "$0")" && pwd); repo=$(cd "$here/.." && pwd)
go=go126
command -v "$go" >/dev/null 2>&1 || go=go
cd "$repo/go" && GOTOOLCHAIN=local GOFLAGS=-mod=vendor "$go" run ./cmd/interop_checks tunables "$repo/spec/corpus/tunables.json"
