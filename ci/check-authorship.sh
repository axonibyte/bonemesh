#!/bin/sh
# Asserts that every commit reachable from a revision was authored AND
# committed by the one identity this repository allows, and, when the
# revision is an annotated tag, that the tag's tagger is that identity too.
#
# WHY THIS EXISTS. Issue #15: a crawl of every ref on 2026-12-31 found a merge
# commit the forge minted when an agent pressed the merge button on PR 13
# (author and committer `plumb <agent-plumb@noreply.forge.axonibyte.com>`), a
# branch commit by `ibis <ibis@ibis.local>`, nine commits with a former
# employer's address, and six merges and ten tags signed `Caleb Power` without
# the initial. Fixing them meant rewriting every sha since 2023 and moving
# every tag. Nothing in the build or the suites can see an identity, so only a
# check like this one notices before a bad commit is pushed past.
#
# The forge is also set to fast-forward-only merges, which removes the button
# that minted the first of those. This check is the second oracle: it would
# refuse that commit even if the setting were changed back.
#
# Usage:
#   sh ci/check-authorship.sh [git-dir] [rev]   check rev's whole history
#                                               (defaults: this repo, HEAD)
#   sh ci/check-authorship.sh --self-test       prove the check can fail
#
# A shallow clone hides history, so a check over one is refused rather than
# passed: CI fetches the full history for this step.
set -eu

# The one declared fact, and it is a policy, not an observable: no file in the
# tree can supply it, and deriving it from the commits being checked would
# agree with whatever they say.
EXPECTED="Caleb L. Power <cpower@axonibyte.com>"

check() { # check <git-dir> <rev>; prints offenders, returns 1 if any
  gd=$1 rev=$2 bad=0
  if [ "$(git --git-dir="$gd" rev-parse --is-shallow-repository)" = true ]; then
    echo "check-authorship: REFUSED: $gd is a shallow clone, so its history cannot be checked" >&2
    return 1
  fi
  # One line per commit: sha, then author and committer as "name <email>",
  # separated by a byte no identity can hold.
  offenders=$(git --git-dir="$gd" log --format='%H%x01%an <%ae>%x01%cn <%ce>' "$rev" |
    awk -F '\001' -v want="$EXPECTED" '
      $2 != want { print $1 " author " $2 }
      $3 != want { print $1 " committer " $3 }')
  if [ -n "$offenders" ]; then
    printf '%s\n' "$offenders" | sed 's/^/check-authorship: REFUSED: /' >&2
    bad=1
  fi
  if [ "$(git --git-dir="$gd" cat-file -t "$rev" 2>/dev/null)" = tag ]; then
    tagger=$(git --git-dir="$gd" for-each-ref --format='%(taggername) %(taggeremail)' "$(git --git-dir="$gd" rev-parse --symbolic-full-name "$rev" 2>/dev/null || echo "$rev")")
    [ -n "$tagger" ] || tagger=$(git --git-dir="$gd" cat-file tag "$rev" | sed -n 's/^tagger \(.*>\) .*/\1/p')
    if [ "$tagger" != "$EXPECTED" ]; then
      echo "check-authorship: REFUSED: tag $rev tagger $tagger" >&2
      bad=1
    fi
  fi
  n=$(git --git-dir="$gd" rev-list --count "$rev")
  [ "$bad" = 0 ] && echo "check-authorship: $n commits from $rev, every one by $EXPECTED"
  return "$bad"
}

# --- self-test ---------------------------------------------------------------
self_test() {
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  passes=0 failures=0

  # A fresh repository whose identities are set per commit, never inherited
  # from whoever runs the self-test.
  mk() { # mk <dir>
    git init -q -b main "$1"
    git -C "$1" config commit.gpgsign false
    git -C "$1" config tag.gpgsign false
  }
  as() { # as "<author name>" <author email> "<committer name>" <committer email> <dir> <git args...>
    an=$1 ae=$2 cn=$3 ce=$4 d=$5; shift 5
    GIT_AUTHOR_NAME=$an GIT_AUTHOR_EMAIL=$ae GIT_COMMITTER_NAME=$cn GIT_COMMITTER_EMAIL=$ce \
      git -C "$d" "$@"
  }
  cal() { d=$1; shift; as "Caleb L. Power" cpower@axonibyte.com "Caleb L. Power" cpower@axonibyte.com "$d" "$@"; }
  base() { # base <dir>: three good commits
    mk "$1"
    for i in 1 2 3; do echo "$i" > "$1/f"; git -C "$1" add f; cal "$1" commit -q -m "good $i"; done
  }

  # arm <accept|refuse> <name> <dir> <rev> [<text the refusal must name>]
  arm() {
    want=$1 name=$2 d=$3 rev=$4 must=${5:-}
    rc=0; out=$(check "$d/.git" "$rev" 2>&1) || rc=$?
    case "$want:$rc" in
      accept:0) ok=1 ;;
      refuse:1) ok=1; [ -z "$must" ] || printf '%s' "$out" | grep -qF -- "$must" || ok=0 ;;
      *) ok=0 ;;
    esac
    if [ "$ok" = 1 ]; then passes=$((passes + 1)); echo "  ok     $want: $name"
    else failures=$((failures + 1)); echo "  BROKEN $want: $name (rc $rc)"; printf '%s\n' "$out" | sed 's/^/         /'
    fi
  }

  echo "check-authorship: self-test"

  base "$tmp/clean"
  cal "$tmp/clean" tag -a v1 -m v1
  arm accept "every commit and the tag are the allowed identity" "$tmp/clean" HEAD
  arm accept "an annotated tag by the allowed identity" "$tmp/clean" v1

  # The real defect: a merge minted by the forge's button, both identities the agent's.
  base "$tmp/forge-merge"
  git -C "$tmp/forge-merge" switch -q -c topic HEAD~1
  echo t > "$tmp/forge-merge/t"; git -C "$tmp/forge-merge" add t; cal "$tmp/forge-merge" commit -q -m topic
  git -C "$tmp/forge-merge" switch -q main
  as plumb agent-plumb@noreply.forge.axonibyte.com plumb agent-plumb@noreply.forge.axonibyte.com \
    "$tmp/forge-merge" merge -q --no-ff -m "Merge pull request 'x' (#13)" topic
  arm refuse "a forge-minted merge commit (PR 13's shape)" "$tmp/forge-merge" HEAD "author plumb <agent-plumb@noreply"

  base "$tmp/agent"
  echo x > "$tmp/agent/f"; git -C "$tmp/agent" add f
  as ibis ibis@ibis.local ibis ibis@ibis.local "$tmp/agent" commit -q -m "tier 14"
  arm refuse "an agent's own identity (pressure-arm's shape)" "$tmp/agent" HEAD "author ibis <ibis@ibis.local>"

  base "$tmp/deep"
  git -C "$tmp/deep" reset -q --hard HEAD~2
  echo d > "$tmp/deep/f"; git -C "$tmp/deep" add f
  as ibis ibis@ibis.local ibis ibis@ibis.local "$tmp/deep" commit -q -m "buried"
  for i in 4 5 6; do echo "$i" > "$tmp/deep/f"; git -C "$tmp/deep" add f; cal "$tmp/deep" commit -q -m "good $i"; done
  arm refuse "an offender buried under good commits" "$tmp/deep" HEAD "author ibis"

  base "$tmp/variant-name"
  echo n > "$tmp/variant-name/f"; git -C "$tmp/variant-name" add f
  as "Caleb Power" cpower@axonibyte.com "Caleb Power" cpower@axonibyte.com "$tmp/variant-name" commit -q -m old
  arm refuse "the name without its initial" "$tmp/variant-name" HEAD "author Caleb Power <cpower"

  base "$tmp/variant-mail"
  echo m > "$tmp/variant-mail/f"; git -C "$tmp/variant-mail" add f
  as "Caleb L. Power" caleb-power@omrf.org "Caleb L. Power" caleb-power@omrf.org "$tmp/variant-mail" commit -q -m bf
  arm refuse "the right name with another address" "$tmp/variant-mail" HEAD "omrf.org"

  base "$tmp/committer"
  echo c > "$tmp/committer/f"; git -C "$tmp/committer" add f
  as "Caleb L. Power" cpower@axonibyte.com plumb agent-plumb@noreply.forge.axonibyte.com "$tmp/committer" commit -q -m rebased
  arm refuse "a good author with another committer" "$tmp/committer" HEAD "committer plumb"

  base "$tmp/tagger"
  GIT_COMMITTER_NAME="Caleb Power" GIT_COMMITTER_EMAIL=cpower@axonibyte.com git -C "$tmp/tagger" tag -a v1 -m v1
  arm refuse "a good commit under a tag with another tagger" "$tmp/tagger" v1 "tagger Caleb Power"

  base "$tmp/full"
  git clone -q --depth 1 "file://$tmp/full" "$tmp/shallow"
  arm refuse "a shallow clone, whose history is hidden" "$tmp/shallow" HEAD "shallow"

  echo "check-authorship: self-test: $passes ok, $failures broken"
  [ "$failures" = 0 ]
}

case "${1:-}" in
  --self-test) self_test ;;
  *)
    gd=${1:-$(git rev-parse --git-dir)}
    rev=${2:-HEAD}
    check "$gd" "$rev" || { echo "check-authorship: FAILED" >&2; exit 1; }
    ;;
esac
