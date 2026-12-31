#!/bin/sh
# Asserts that a released Go version can actually be fetched the way a consumer
# fetches it: `go mod download` of the tagged version, from an empty module
# cache, once straight from the forge (GOPROXY=direct) and once through the
# public proxy (proxy.golang.org), with the checksum database on.
#
# WHY THIS EXISTS (issue #26, the gap D25 names). CI's push trigger ignores
# `go/v*` tags on purpose: such a tag names the same commit as the bare release
# tag, so every suite has already run on that tree. But "the tree is green" and
# "`go get` of this version works" are different claims. The second depends on
# the tag existing on the public forge, on the forge answering `?go-get=1`, on
# the module path matching its directory, and on the checksum database
# accepting the zip, and none of those is visible to a test. Every Go release
# until now was checked by hand.
#
# TWO ROUTES, AND BOTH MUST AGREE. The direct route proves the forge serves the
# version; the proxy route is what most consumers take by default. Each is run
# from its own empty GOMODCACHE so nothing cached from the other, or from an
# earlier run, can answer for it. The two h1: sums must then be equal: two
# fetches by different routes, checked against each other and both against
# sum.golang.org.
#
# The proxy fetches a new version from the forge on first request, but it may
# lag, so that route is retried for a bounded time (GO_TAG_PROXY_WAIT seconds,
# default 600) and then fails. The direct route is not retried: the forge either
# serves the tag or it does not.
#
# Usage:
#   sh ci/check-go-tag.sh <go/vX.Y.Z | vX.Y.Z>   check one released version
#   sh ci/check-go-tag.sh --self-test             prove the check can fail
#
# GO names the go binary (default: go126 if present, else go).
set -eu

MODULE_BASE="forge.axonibyte.com/axonibyte/bonemesh/go"
PROXY="https://proxy.golang.org"
SUMDB="sum.golang.org"

go=${GO:-}
if [ -z "$go" ]; then
  go=go126
  command -v "$go" >/dev/null 2>&1 || go=go
fi

note() { echo "check-go-tag: $*"; }

# The module path a version lives at: Go's major-version suffix from v2 on.
module_for() {
  major=${1#v}
  major=${major%%.*}
  if [ "$major" -ge 2 ]; then echo "$MODULE_BASE/v$major"; else echo "$MODULE_BASE"; fi
}

# One `go mod download -json` of $mod@$ver through $proxy, from an empty cache,
# with every setting that could change the answer pinned: GOENV=off so a
# developer's `go env -w` cannot reroute it, GOPRIVATE/GONOSUMDB/GONOSUMCHECK
# empty so the checksum database is consulted, GOFLAGS=-modcacherw so the cache
# can be removed afterwards. Prints the h1: sum on success; on failure says why
# on stderr and returns 1.
fetch() { # fetch <proxy> <module> <version>
  p=$1; m=$2; v=$3
  work=$(mktemp -d)
  rc=0
  (
    cd "$work" &&
    env GOENV=off GOTOOLCHAIN=local GOFLAGS=-modcacherw \
        GOPATH="$work/gopath" GOMODCACHE="$work/modcache" GOCACHE="$work/cache" \
        GOPROXY="$p" GOSUMDB="$SUMDB" GOPRIVATE= GONOPROXY= GONOSUMDB= GONOSUMCHECK= GOINSECURE= \
        timeout 300 "$go" mod download -json "$m@$v"
  ) > "$work/out.json" 2> "$work/err.txt" || rc=$?
  ok=1
  got_v=$(sed -n 's/^[[:space:]]*"Version": "\(.*\)",*$/\1/p' "$work/out.json" | head -1)
  sum=$(sed -n 's/^[[:space:]]*"Sum": "\(h1:.*\)",*$/\1/p' "$work/out.json" | head -1)
  zip=$(sed -n 's/^[[:space:]]*"Zip": "\(.*\)",*$/\1/p' "$work/out.json" | head -1)
  err=$(sed -n 's/^[[:space:]]*"Error": "\(.*\)",*$/\1/p' "$work/out.json" | head -1)
  if [ "$rc" != 0 ]; then
    echo "check-go-tag:   $p: go mod download rc=$rc${err:+: $err}" >&2
    sed 's/^/check-go-tag:     /' "$work/err.txt" | head -5 >&2
    ok=0
  elif [ -n "$err" ]; then
    echo "check-go-tag:   $p: $err" >&2; ok=0
  elif [ "$got_v" != "$v" ]; then
    echo "check-go-tag:   $p: asked for $v, got '$got_v'" >&2; ok=0
  elif [ -z "$sum" ]; then
    echo "check-go-tag:   $p: no h1: sum in the answer" >&2; ok=0
  elif [ -z "$zip" ] || [ ! -s "$zip" ]; then
    echo "check-go-tag:   $p: no module zip in the cache" >&2; ok=0
  fi
  rm -rf "$work"
  [ "$ok" = 1 ] || return 1
  echo "$sum"
}

# The whole check for one version. $2 is how long the proxy route may keep
# retrying, in seconds.
check_version() { # check_version <vX.Y.Z> <proxy-wait-seconds>
  v=$1; wait=$2
  m=$(module_for "$v")
  note "$m@$v"

  if ! direct=$(fetch direct "$m" "$v"); then
    echo "check-go-tag: REFUSED: $m@$v cannot be fetched from the forge (GOPROXY=direct)" >&2
    return 1
  fi
  note "  direct: $direct"

  deadline=$(( $(date +%s) + wait ))
  tries=0
  while :; do
    tries=$((tries + 1))
    if proxied=$(fetch "$PROXY" "$m" "$v"); then
      break
    fi
    if [ "$(date +%s)" -ge "$deadline" ]; then
      echo "check-go-tag: REFUSED: $m@$v cannot be fetched through $PROXY after $tries attempt(s) over ${wait}s" >&2
      return 1
    fi
    note "  proxy: not yet (attempt $tries); retrying in 30s"
    sleep 30
  done
  note "  proxy:  $proxied"

  same_sum "$direct" "$proxied" || {
    echo "check-go-tag: REFUSED: the forge and $PROXY serve different contents for $m@$v ($direct vs $proxied)" >&2
    return 1
  }
  note "  both routes serve the same module, accepted by $SUMDB"
}

same_sum() { [ -n "$1" ] && [ "$1" = "$2" ]; }

# A tag or bare version, normalized to vX.Y.Z; anything else is refused before
# any network call, so a malformed ref cannot pass as "not yet on the proxy".
version_of() {
  t=${1#refs/tags/}
  t=${t#go/}
  case $t in
    v[0-9]*.[0-9]*.[0-9]*) ;;
    *) return 1 ;;
  esac
  if printf '%s\n' "$t" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$'; then
    echo "$t"
  else
    return 1
  fi
}

# --- self-test ---------------------------------------------------------------
#
# A check nobody has watched fail is of unmeasured value. The refuse arms ask
# for a version that does not exist, which is exactly what a missing or
# mistyped tag looks like to a consumer, through each route on its own (the
# whole check stops at the direct route, so it alone would never show the proxy
# route refusing); the accept arms ask for v3.5.0, a release known to be
# fetchable both ways. A version that does not exist is not going to appear, so
# it gets no proxy retry time.
#
# The answer-reading arms run a stand-in `go` that exits 0 and prints the
# answer a broken fetch could produce, since the real go cannot be made to.
self_test() {
  passes=0
  failures=0
  arm() { # arm <accept|refuse> <name> <command...>
    want=$1; name=$2; shift 2
    if "$@" >/dev/null 2>&1; then got=accept; else got=refuse; fi
    if [ "$got" = "$want" ]; then
      echo "  ok      $name ($got)"
      passes=$((passes + 1))
    else
      echo "  BROKEN  $name: wanted $want, got $got" >&2
      failures=$((failures + 1))
    fi
  }
  m=$(module_for v3.5.0)
  echo "check-go-tag: self-test"
  arm refuse "a malformed tag is refused before any fetch" version_of go/v3.5
  arm refuse "a tag for another subdirectory is refused" version_of spec/v3.5.0
  arm accept "a go/ tag names its version" version_of go/v3.5.0
  arm refuse "differing h1: sums are refused" same_sum h1:aaa= h1:bbb=
  arm refuse "an empty h1: sum is refused" same_sum "" ""

  arm refuse "v3.999.0 (does not exist) through the forge" fetch direct "$m" v3.999.0
  arm refuse "v3.999.0 (does not exist) through $PROXY" fetch "$PROXY" "$m" v3.999.0
  arm refuse "v3.999.0 (does not exist), the whole check" check_version v3.999.0 0
  arm accept "v3.5.0 through the forge" fetch direct "$m" v3.5.0
  arm accept "v3.5.0 through $PROXY" fetch "$PROXY" "$m" v3.5.0
  arm accept "v3.5.0, the whole check" check_version v3.5.0 "${GO_TAG_PROXY_WAIT:-600}"

  # After the real fetches, so a module cache they left behind would be seen by
  # the stand-in's clean-cache check below.
  fake=$(mktemp -d)
  real_go=$go
  echo zip > "$fake/m.zip"
  # The same shape `go mod download -json` prints: one field per line, tab
  # indented. $FAKE_GO picks the answer; the zip path is substituted below.
  cat > "$fake/go" <<'FAKE'
#!/bin/sh
# Every call records the route it was given, and an environment that would not
# give a clean, checksummed fetch through exactly that route is an error.
echo "$GOPROXY" >> "$FAKE_LOG"
if [ "$GOSUMDB" != sum.golang.org ] || [ -n "$GONOSUMDB$GONOSUMCHECK$GOPRIVATE$GONOPROXY$GOINSECURE" ] ||
   [ "$GOENV" != off ] || [ -n "$(ls -A "$GOMODCACHE" 2>/dev/null)" ] ||
   { [ -n "${FAKE_WANT_PROXY:-}" ] && [ "$GOPROXY" != "$FAKE_WANT_PROXY" ]; }; then
  printf '{\n\t"Error": "stand-in: wrong environment"\n}\n'
  exit 1
fi
rc=0
case "$FAKE_GO" in
  good)    v=v3.5.0; s='"Sum": "h1:x=",'; z=ZIP; e= ;;
  error)   v=v3.5.0; s='"Sum": "h1:x=",'; z=ZIP; e='"Error": "boom",' ;;
  rc)      v=v3.5.0; s='"Sum": "h1:x=",'; z=ZIP; e=; rc=1 ;;
  version) v=v3.4.0; s='"Sum": "h1:x=",'; z=ZIP; e= ;;
  nosum)   v=v3.5.0; s=; z=ZIP; e= ;;
  nozip)   v=v3.5.0; s='"Sum": "h1:x=",'; z=/nonexistent/m.zip; e= ;;
esac
printf '{\n\t"Path": "m",\n\t"Version": "%s",\n' "$v"
[ -n "$e" ] && printf '\t%s\n' "$e"
[ -n "$s" ] && printf '\t%s\n' "$s"
[ -n "$z" ] && printf '\t"Zip": "%s",\n' "$z"
printf '\t"GoMod": "x"\n}\n'
exit $rc
FAKE
  sed -e "s|=ZIP;|=$fake/m.zip;|" "$fake/go" > "$fake/go.new" && mv "$fake/go.new" "$fake/go"
  chmod +x "$fake/go"
  go=$fake/go
  export FAKE_LOG="$fake/log"
  export FAKE_GO=good; arm accept "stand-in: a complete answer is read as success (control)" fetch direct "$m" v3.5.0
  export FAKE_GO=error; arm refuse "stand-in: an answer carrying Error" fetch direct "$m" v3.5.0
  export FAKE_GO=rc; arm refuse "stand-in: a complete answer from a go that exited non-zero" fetch direct "$m" v3.5.0
  export FAKE_GO=version; arm refuse "stand-in: an answer for another version" fetch direct "$m" v3.5.0
  export FAKE_GO=nosum; arm refuse "stand-in: an answer without an h1: sum" fetch direct "$m" v3.5.0
  export FAKE_GO=nozip; arm refuse "stand-in: an answer whose zip is not in the cache" fetch direct "$m" v3.5.0
  export FAKE_GO=good
  export FAKE_WANT_PROXY=direct
  arm accept "stand-in: the direct route is GOPROXY=direct alone, sumdb on, clean cache" fetch direct "$m" v3.5.0
  arm refuse "stand-in: the environment check sees a different route (control)" fetch "$PROXY" "$m" v3.5.0
  export FAKE_WANT_PROXY="$PROXY"
  arm accept "stand-in: the proxy route is $PROXY alone, sumdb on, clean cache" fetch "$PROXY" "$m" v3.5.0
  unset FAKE_WANT_PROXY
  routes() { : > "$FAKE_LOG"; check_version v3.5.0 0 && [ "$(cat "$FAKE_LOG")" = "direct
$PROXY" ]; }
  arm accept "stand-in: the whole check takes the direct route, then the proxy" routes
  go=$real_go
  unset FAKE_GO FAKE_LOG
  rm -rf "$fake"

  echo "check-go-tag: self-test: $passes ok, $failures broken"
  [ "$failures" = 0 ]
}

command -v "$go" >/dev/null 2>&1 || { echo "check-go-tag: no go binary ('$go')" >&2; exit 1; }

case "${1:-}" in
  --self-test)
    self_test
    ;;
  ""|-*)
    echo "usage: check-go-tag.sh <go/vX.Y.Z | vX.Y.Z> | --self-test" >&2
    exit 2
    ;;
  *)
    v=$(version_of "$1") || { echo "check-go-tag: REFUSED: '$1' is not a go/vX.Y.Z tag" >&2; exit 1; }
    check_version "$v" "${GO_TAG_PROXY_WAIT:-600}"
    note "green"
    ;;
esac
