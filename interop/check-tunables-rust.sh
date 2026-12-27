#!/bin/sh
# Rust reading of BONEMESH_* values against the shared corpus
# (spec/corpus/tunables.json): exactly the inputs accepted, exactly the value read.
set -eu
here=$(cd "$(dirname "$0")" && pwd); repo=$(cd "$here/.." && pwd)
cd "$repo/rust" && cargo run --offline --quiet --bin interop_checks -- tunables "$repo/spec/corpus/tunables.json"
