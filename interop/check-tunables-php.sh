#!/bin/sh
# PHP strict tunable reading against the shared corpus (spec/corpus/tunables.json).
set -eu
here=$(cd "$(dirname "$0")" && pwd); repo=$(cd "$here/.." && pwd)
exec php "$repo/php/bin/interop_checks.php" tunables "$repo/spec/corpus/tunables.json"
