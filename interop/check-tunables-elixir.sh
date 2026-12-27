#!/bin/sh
# Elixir strict tunable reading against the shared corpus (spec/corpus/tunables.json).
set -eu
here=$(cd "$(dirname "$0")" && pwd); repo=$(cd "$here/.." && pwd)
cd "$repo/elixir" && mix run --no-start scripts/tunables_check.exs "$repo/spec/corpus/tunables.json"
