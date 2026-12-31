#!/bin/sh
# The single source of truth for "what does implementation X publish".
#
# Sibling of ci/test-impl.sh, and for the same reason (issue #27): a release
# carried the Java jar and nothing else, so six of the seven ports had no
# published artifact, and the one step that built anything lived inline in the
# workflow where nobody could run it by hand. A change to how a language is
# packaged is now a change in this file, which anyone can run.
#
# PACKAGES, NEVER COMPILED BINARIES. Both CI runners are FreeBSD, so a binary
# built there is a FreeBSD-only artifact that looks, in a release listing,
# exactly like something a Linux user could run. Every artifact below is the
# language's own platform-independent package or a source archive:
#
#   java    bonemesh.jar                      gradle shadowJar (as before)
#   rust    bonemesh-X.Y.Z.crate              cargo package
#   js      bonemesh-X.Y.Z.tgz                npm pack
#   python  bonemesh-X.Y.Z-py3-none-any.whl   uv build (wheel)
#           bonemesh-X.Y.Z.tar.gz             uv build (sdist)
#   php     bonemesh-php-X.Y.Z.zip            source archive, composer.json inside
#   elixir  bonemesh-elixir-X.Y.Z.tar.gz      source archive (Hex is not offline)
#   go      no file: a Go module, fetched by its go/vX.Y.Z tag
#
# Every package except the jar carries the repository's LICENSE. The js,
# python, php and elixir packages are built from a staging copy of the port's
# TRACKED files plus LICENSE, so nothing untracked (a .venv, node_modules,
# _build, out/) can leak in and the source tree is never modified; rust names
# the file through `license-file` in Cargo.toml, which cargo copies in.
#
# What remains to publish each one to its registry, and with which command, is
# in docs/releasing.md: every registry needs the owner's account.
#
# Usage:
#   sh ci/package-impl.sh --list             the implementations that package
#   sh ci/package-impl.sh --expect [<ver>]   every artifact name, one per line
#   sh ci/package-impl.sh <impl> <outdir>    build one implementation's artifacts
#
# Each build is made in a fresh directory and must produce EXACTLY the names
# `--expect` declares for that implementation -- nothing missing, nothing extra
# (uv, for one, writes a .gitignore beside its output) -- before anything is
# moved into <outdir>.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/.." && pwd)
cd "$repo"

PACKAGED="java rust js python php elixir"

version() { sed -n 's/^prjVersion=//p' java/gradle.properties | head -1; }

log() { echo "package-impl: $*"; }
die() { echo "package-impl: $*" >&2; exit 1; }

# The artifact names one implementation must produce for version $2.
expect_impl() {
  v=$2
  case $1 in
    java)   echo "bonemesh.jar" ;;
    rust)   echo "bonemesh-$v.crate" ;;
    js)     echo "bonemesh-$v.tgz" ;;
    python) echo "bonemesh-$v-py3-none-any.whl"; echo "bonemesh-$v.tar.gz" ;;
    php)    echo "bonemesh-php-$v.zip" ;;
    elixir) echo "bonemesh-elixir-$v.tar.gz" ;;
    *) return 1 ;;
  esac
}

case "${1:?usage: package-impl.sh --list | --expect [<ver>] | <impl> <outdir>}" in
  --list)
    for i in $PACKAGED; do echo "$i"; done
    exit 0 ;;
  --expect)
    v=${2:-$(version)}
    for i in $PACKAGED; do expect_impl "$i" "$v"; done
    exit 0 ;;
esac

impl=$1
case "$impl" in
  go)
    # Not an oversight. The Go implementation is a module, resolved by its
    # go/vX.Y.Z tag through any Go proxy and checksummed by sum.golang.org,
    # which is better than a file: nobody downloads anything by hand, and
    # .forgejo/workflows/go-tag.yml proves each tag fetchable (issue #26). The
    # operator tools (bonemesh-ca, bonemesh-inspect) would be real artifacts
    # and are deliberately not built, for the FreeBSD reason above.
    v=$(version)
    echo "package-impl: go publishes no file: it is a Go module, fetched by the go/v$v tag:" >&2
    echo "package-impl:   go get forge.axonibyte.com/axonibyte/bonemesh/go/v3@v$v" >&2
    exit 2 ;;
esac
case " $PACKAGED " in
  *" $impl "*) ;;
  *) echo "package-impl: unknown implementation '$impl'" >&2; exit 2 ;;
esac

[ -n "${2:-}" ] || die "usage: package-impl.sh <impl> <outdir>"
mkdir -p "$2"
out=$(cd "$2" && pwd)
ver=$(version)
[ -n "$ver" ] || die "java/gradle.properties declares no prjVersion"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
built="$work/built"
mkdir "$built"

# A copy of the port's tracked files, and LICENSE, at $work/stage/<dir>.
stage() {
  mkdir -p "$work/stage"
  files=$(git ls-files -- "$1")
  [ -n "$files" ] || die "git tracks no files under $1/ (is this a git checkout?)"
  printf '%s\n' "$files" | tar -cf - -T - | (cd "$work/stage" && tar -xf -)
  cp LICENSE "$work/stage/$1/LICENSE"
}

# A zip of directory $2 (relative to $1) at $3, with the first tool that can
# write one: zip(1), or a libarchive tar (FreeBSD's and macOS's own tar).
zip_dir() {
  if command -v zip >/dev/null 2>&1; then
    (cd "$1" && zip -qr "$3" "$2")
  elif tar --version 2>/dev/null | grep -q bsdtar; then
    (cd "$1" && tar --format zip -cf "$3" "$2")
  elif command -v bsdtar >/dev/null 2>&1; then
    (cd "$1" && bsdtar --format zip -cf "$3" "$2")
  else
    die "no zip writer: install zip, or libarchive's bsdtar"
  fi
}

case "$impl" in
  java)
    # The shadow jar, the one artifact releases have always carried. Its name
    # is unversioned by gradle's archive settings, which is why every corpus
    # check can reach it as build/libs/bonemesh.jar.
    log "gradle clean test shadowJar"
    (cd java && bash ./gradlew --no-daemon --console=plain clean test shadowJar)
    for j in java/build/libs/*.jar; do
      [ -f "$j" ] && cp "$j" "$built/"
    done
    ;;

  rust)
    # --offline because vendor/ is what makes this port's build hermetic, and
    # --no-verify is FORCED BY THAT, not chosen for speed: verify recompiles
    # the packaged crate in a directory where vendor/ does not exist, so it
    # would reach for crates.io. `cargo test --offline` proves the source
    # compiles; nothing here proves the .crate builds on its own, which is
    # what `cargo publish` (verify on, networked) will check before uploading.
    log "cargo package (offline, unverified: see the comment)"
    (cd rust && cargo package --offline --no-verify --quiet)
    cp "${CARGO_TARGET_DIR:-rust/target}/package/bonemesh-$ver.crate" "$built/"
    ;;

  js)
    # `private: true` stops `npm publish` and not `npm pack`: a tarball anyone
    # can `npm install` from a file or URL, with no accidental registry push.
    stage js
    log "npm pack"
    (cd "$work/stage/js" && npm pack --silent --pack-destination "$built" >/dev/null)
    ;;

  python)
    # Wheel AND sdist: the wheel is what installs, the sdist is what a
    # distribution packager or an air-gapped site wants. Hatchling picks up
    # LICENSE by name. Built into its own directory and only the two packages
    # copied out, because uv also writes a .gitignore there.
    stage python
    log "uv build (sdist + wheel)"
    (cd "$work/stage/python" && uv build --quiet --out-dir "$work/uv")
    cp "$work/uv/"*.whl "$work/uv/"*.tar.gz "$built/"
    ;;

  php)
    # A source archive: src/ with its own PSR-4 autoloader, composer.json, the
    # interop driver and the tests, README and LICENSE, under
    # bonemesh-php-X.Y.Z/. Consumed with
    # `require 'bonemesh-php-X.Y.Z/src/autoload.php'`. Packagist reads packages
    # from a repository's root, so publishing there needs a split repository
    # (see docs/releasing.md).
    stage php
    mv "$work/stage/php" "$work/stage/bonemesh-php-$ver"
    log "zip of the tracked php/ tree"
    zip_dir "$work/stage" "bonemesh-php-$ver" "$built/bonemesh-php-$ver.zip"
    ;;

  elixir)
    # A source archive, consumed as a path dependency:
    # {:bonemesh, path: "bonemesh-elixir-X.Y.Z"}. `mix hex.build` would make
    # the Hex tarball instead, but Hex is a mix archive fetched from
    # builds.hex.pm, not part of Elixir, so it cannot be assumed on a runner,
    # and mix.exs has no `package` stanza for it to read (see
    # docs/releasing.md).
    stage elixir
    mv "$work/stage/elixir" "$work/stage/bonemesh-elixir-$ver"
    log "tar.gz of the tracked elixir/ tree"
    (cd "$work/stage" && tar -czf "$built/bonemesh-elixir-$ver.tar.gz" "bonemesh-elixir-$ver")
    ;;
esac

# Exactly the declared names, or nothing reaches $out. `ls -A`, not `ls`, so
# a stray dotfile is seen and refused rather than skipped.
want=$(expect_impl "$impl" "$ver" | sort)
got=$(cd "$built" && ls -A | sort)
if [ "$want" != "$got" ]; then
  echo "package-impl: REFUSED: $impl built the wrong set" >&2
  echo "declared:" >&2; printf '%s\n' "$want" | sed 's/^/  /' >&2
  echo "built:" >&2;    printf '%s\n' "$got"  | sed 's/^/  /' >&2
  exit 1
fi
for f in $got; do
  [ -s "$built/$f" ] || die "REFUSED: $impl built an empty $f"
  [ ! -e "$out/$f" ] || die "REFUSED: $out/$f already exists"
done
for f in $got; do
  # cp, not mv: the work directory is usually on another filesystem, where mv
  # copies and then tries to carry the temp directory's group over.
  cp "$built/$f" "$out/$f"
  log "$impl: $f $(wc -c < "$out/$f" | tr -d ' ') bytes"
done
log "$impl: green"
