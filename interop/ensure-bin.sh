#!/bin/sh
# Ensures a compiled helper binary is at least as new as its sources, rebuilding
# it when it is not.
#
# This is ensure-jar.sh's fix applied to the rest of the fleet. Every caller used
# to guard its build with `[ -x "$bin" ] || build`, which rebuilds only when the
# binary is ABSENT -- so editing a source and re-running a tier silently exercised
# the previous build. That is a check reporting PASS for code that is not the code
# under test, and it is not hypothetical: the 3.3.0 splitting work was invisible to
# the interop matrix until this was fixed, because interop_node had been built
# before it and the matrix dutifully tested the old binary. Five of seven cells
# "failed" for reasons that had already been fixed, and go's rows "failed" for a
# reason that had never existed.
#
# An mtime comparison costs milliseconds when the binary is current, so no caller
# pays a build on every invocation.
#
# Usage: ensure-bin.sh go <command-name>    (builds repo/go/<name> from ./cmd/<name>)
#        ensure-bin.sh rust <binary-name>   (builds repo/rust/target/debug/<name>)
#        ensure-bin.sh --self-test          (prove it rebuilds a stale binary, D16)
set -eu

here=$(cd "$(dirname "$0")" && pwd)

# --- self-test ---------------------------------------------------------------
# Runs a copy of this script in a throwaway tree whose compilers are stubs that
# log each build, so the decision under test is the script's own: build when the
# binary is absent, stay quiet when it is current, rebuild when a source is newer.
# The third is defect D16 -- `[ -x "$bin" ] || build` passes the first two arms
# and fails it -- so the stale arms are the ones that matter, and the current arm
# keeps a fix that rebuilt unconditionally from passing too. Times are set with
# touch -t rather than left to the clock, so the order never depends on how fine
# a filesystem's timestamps are.
self_test() {
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  passes=0
  failures=0
  mkdir -p "$tmp/interop" "$tmp/go/cmd/tool" "$tmp/go/node" "$tmp/rust/src" "$tmp/stubs"
  cp "$here/ensure-bin.sh" "$tmp/interop/ensure-bin.sh"
  echo 'package main' > "$tmp/go/cmd/tool/main.go"
  echo 'package node' > "$tmp/go/node/node.go"
  echo 'module x' > "$tmp/go/go.mod"
  echo 'fn main() {}' > "$tmp/rust/src/main.rs"
  echo '[package]' > "$tmp/rust/Cargo.toml"
  # Directories too: find -newer sees a source root's own mtime, which creating
  # the files just moved.
  find "$tmp/go" "$tmp/rust" -exec touch -t 202001010000 {} +
  # Each stub records the build in $ENSURE_BIN_BUILDS and produces the binary
  # where the real compiler would.
  cat > "$tmp/stubs/go126" <<'STUB'
#!/bin/sh
echo "go $*" >> "$ENSURE_BIN_BUILDS"
while [ $# -gt 0 ]; do
  if [ "$1" = -o ]; then : > "$2"; chmod +x "$2"; fi
  shift
done
STUB
  cp "$tmp/stubs/go126" "$tmp/stubs/go"
  cat > "$tmp/stubs/cargo" <<'STUB'
#!/bin/sh
echo "cargo $*" >> "$ENSURE_BIN_BUILDS"
mkdir -p target/debug
: > target/debug/tool
chmod +x target/debug/tool
STUB
  chmod +x "$tmp/stubs/go126" "$tmp/stubs/go" "$tmp/stubs/cargo"
  : > "$tmp/builds"

  # arm <name> <lang> <builds this run should cause: 0 or 1>
  arm() {
    before=$(wc -l < "$tmp/builds" | tr -d ' ')
    if ! ENSURE_BIN_BUILDS="$tmp/builds" PATH="$tmp/stubs:$PATH" \
        sh "$tmp/interop/ensure-bin.sh" "$2" tool >/dev/null 2>&1; then
      failures=$((failures + 1)); echo "  BROKEN $1: ensure-bin.sh exited nonzero"; return
    fi
    got=$(($(wc -l < "$tmp/builds" | tr -d ' ') - before))
    if [ "$got" = "$3" ]; then passes=$((passes + 1)); echo "  ok     $1"
    else failures=$((failures + 1)); echo "  BROKEN $1: $got builds, expected $3"
    fi
  }

  echo "ensure-bin: self-test"
  arm "go: an absent binary is built" go 1
  touch -t 202101010000 "$tmp/go/tool"
  arm "go: a binary newer than every source is left alone" go 0
  touch "$tmp/go/node/node.go"
  arm "go: a source edited after the build rebuilds (D16)" go 1
  touch -t 202001010000 "$tmp/go/node/node.go"
  touch -t 202101010000 "$tmp/go/tool"
  touch "$tmp/go/go.mod"
  arm "go: a go.mod edited after the build rebuilds" go 1
  arm "rust: an absent binary is built" rust 1
  touch -t 202101010000 "$tmp/rust/target/debug/tool"
  arm "rust: a binary newer than every source is left alone" rust 0
  touch "$tmp/rust/src/main.rs"
  arm "rust: a source edited after the build rebuilds (D16)" rust 1

  echo "ensure-bin: self-test: $passes ok, $failures broken"
  [ "$failures" = 0 ]
}

if [ "${1:-}" = --self-test ]; then
  self_test
  exit $?
fi

repo=$(cd "$here/.." && pwd)
lang=${1:?usage: ensure-bin.sh <go|rust> <name>}
name=${2:?usage: ensure-bin.sh <go|rust> <name>}

case "$lang" in
  go)
    bin="$repo/go/$name"
    srcs="$repo/go/cmd $repo/go/node $repo/go/message $repo/go/routing $repo/go/frame \
          $repo/go/transport $repo/go/handshake $repo/go/keyschedule $repo/go/crypto \
          $repo/go/cert $repo/go/canon $repo/go/go.mod"
    build() {
      echo "building go/$name ($1)..." >&2
      g=go126; command -v "$g" >/dev/null 2>&1 || g=go
      (cd "$repo/go" && GOTOOLCHAIN=local GOFLAGS=-mod=vendor "$g" build -o "$name" "./cmd/$name")
    }
    ;;
  rust)
    bin="$repo/rust/target/debug/$name"
    srcs="$repo/rust/src $repo/rust/Cargo.toml"
    build() {
      echo "building rust $name ($1)..." >&2
      (cd "$repo/rust" && cargo build --offline --quiet --bin "$name")
    }
    ;;
  *)
    echo "ensure-bin.sh: unknown language '$lang'" >&2
    exit 2
    ;;
esac

if [ ! -x "$bin" ]; then
  build "not present"
  exit 0
fi

# -print -quit stops at the first newer input, so this stays cheap on a big tree.
# shellcheck disable=SC2086  # srcs is a deliberate word-split list of roots
stale=$(find $srcs -newer "$bin" -print -quit 2>/dev/null || true)
if [ -n "$stale" ]; then
  build "sources newer than the binary"
fi
