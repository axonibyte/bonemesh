# shellcheck shell=sh
# Port helpers shared by the interop tiers. Sourced, not run.
#
# Every tier is run with `sh`, and on the interop guest /bin/sh is dash, which has
# no /dev/tcp (nor does FreeBSD's sh, on the driver host). The tiers used to probe
# with `(exec 3<>/dev/tcp/127.0.0.1/$p)` directly, and under those shells that
# probe ALWAYS fails, quietly:
#   - free_port saw every port as free, so every cell was handed the same base port;
#   - the wait for a listener never saw one, so it was a blind sleep of its cap
#     (10 s) and then went on as if the listener were up.
# Nothing broke while every listener happened to bind inside 10 s. Elixir, the
# first slow starter to join the guest run (3.4.x), did not, and the matrix failed
# its cells for reasons that had nothing to do with the protocol. tier10 and tier12
# already worked around it by probing under bash; this is that probe, shared.
#
# There is no fallback: a host without bash cannot tell a bound listener from an
# absent one, so it stops here rather than degrading to the blind sleep.
command -v bash >/dev/null 2>&1 || {
  echo "interop/ports.sh: bash is required for the TCP port probe (dash and FreeBSD sh have no /dev/tcp)" >&2
  exit 2
}

# port_open PORT -- true iff something on 127.0.0.1 accepts a TCP connection there.
port_open() { bash -c "exec 3<>/dev/tcp/127.0.0.1/$1" 2>/dev/null; }

# free_port BASE -- the first port at or above BASE that nothing is listening on.
free_port() { p=$1; while port_open "$p"; do p=$((p + 1)); done; echo "$p"; }

# wait_bind PORT [TRIES] -- wait (TRIES x 0.1 s, default 60 s) for a listener on
# PORT. Returns 1 if none ever binds, so the caller can say so instead of going on.
wait_bind() {
  t=0
  while ! port_open "$1"; do
    t=$((t + 1)); [ "$t" -ge "${2:-600}" ] && return 1
    sleep 0.1
  done
}
