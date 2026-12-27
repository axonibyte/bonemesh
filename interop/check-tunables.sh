#!/bin/sh
# Cross-language tunable values: the Java reading of BONEMESH_* values must accept
# exactly the inputs, and read exactly the values, pinned in the shared corpus
# (spec/corpus/tunables.json).
#
# Runs where the whole repo is present (the driver, and the interop tenant).
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/.." && pwd)
corpus="$repo/spec/corpus/tunables.json"
jar="$repo/java/build/libs/bonemesh.jar"

sh "$here/ensure-jar.sh"

echo "checking the Java tunable reading against $corpus"
java -cp "$jar" com.axonibyte.bonemesh.v3.TunablesCheck "$corpus"
