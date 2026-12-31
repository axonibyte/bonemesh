#!/bin/sh
# Tier 15 -- sockets behave the same in every implementation (protocol.md 3.1).
#
# cal's rule: a peer must not be able to tell which language a node is written in
# from how it behaves. Before 3.1 each runtime's socket defaults leaked through:
# Elixir could not rebind its port through TIME_WAIT, Go ran a kernel keepalive,
# four of seven refused IPv6, three dialed with no deadline, and the listen
# backlog was whatever the language picked. This tier checks every usable driver
# from OUTSIDE the process, the way a peer would see it:
#
#   1. a default listener accepts both an IPv4 (127.0.0.1) and an IPv6 (::1) peer;
#   2. its listen queue is the host's maximum (ss Send-Q on a LISTEN socket is the
#      backlog: min(65535 requested, net.core.somaxconn));
#   3. no socket it accepts or dials carries a kernel keepalive timer;
#   4. with its port held in TIME_WAIT (made by the tier, and proven to refuse a
#      bind without SO_REUSEADDR), it binds that port and delivers;
#   5. given --listen-host 127.0.0.1 it accepts IPv4 and refuses ::1;
#   6. as a dialer it reaches an IPv6 literal, and a dial into a black hole gives
#      up after 5 s (measured against the driver's own start-up time).
#
# NOT PROVEN HERE: TCP_NODELAY. Linux shows it nowhere outside the process, so it
# is held by each language's own unit test, which reads it back with getsockopt.
#
# Needs Linux ss + iptables + ip6tables as root, so it runs on the interop guest;
# elsewhere it no-ops loudly (exit 0) rather than pretending to have run.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/.." && pwd)

for t in ss iptables ip6tables; do
  if ! command -v "$t" >/dev/null 2>&1 || [ "$(id -u)" != 0 ]; then
    echo "tier 15: needs Linux ss + iptables + ip6tables as root; not available here -- skipping (runs on the interop guest)"
    exit 0
  fi
done

cabin="$repo/go/bonemesh-ca"
mesh="tier15-mesh"
work=$(mktemp -d)
drop_port=""
cleanup() {
  if [ -n "$drop_port" ]; then
    iptables -D INPUT -i lo -p tcp --dport "$drop_port" -j DROP 2>/dev/null || true
    ip6tables -D INPUT -i lo -p tcp --dport "$drop_port" -j DROP 2>/dev/null || true
  fi
  rm -rf "$work"
  for j in $(jobs -p); do kill "$j" 2>/dev/null || true; done
}
trap cleanup EXIT

ca() { "$cabin" "$@" >/dev/null 2>&1; }
sh "$here/ensure-bin.sh" go bonemesh-ca

# shellcheck source=interop/ports.sh
. "$here/ports.sh"
echo 37500 > "$work/next-port"
next_port() { p=$(($(cat "$work/next-port") + 1)); echo "$p" > "$work/next-port"; echo "$p"; }

# --- the oracles, each self-tested before any driver is judged -------------------

# The backlog a LISTEN socket on $1 reports (ss -l: Send-Q is the backlog).
backlog_of() { ss -Htln "sport = :$1" | awk 'NR==1 {print $3}'; }
# The backlog every implementation must end with: 65535 requested, capped by the host.
somax=$(cat /proc/sys/net/core/somaxconn)
want_backlog=$somax
[ "$want_backlog" -gt 65535 ] && want_backlog=65535

# Lines of `ss -tno` output that carry a keepalive timer.
keepalive_lines() { grep -c 'timer:(keepalive' || true; }
synthetic='ESTAB 0 0 127.0.0.1:37501 127.0.0.1:51000 timer:(keepalive,14sec,0)'
[ "$(echo "$synthetic" | keepalive_lines)" = 1 ] || { echo "tier 15: SELF-TEST FAILED -- the keepalive oracle misses a keepalive timer"; exit 1; }
[ "$(echo 'ESTAB 0 0 127.0.0.1:37501 127.0.0.1:51000' | keepalive_lines)" = 0 ] || { echo "tier 15: SELF-TEST FAILED -- the keepalive oracle fires on a socket without one"; exit 1; }

p1=$(next_port); p2=$(next_port)
[ "$p1" != "$p2" ] || { echo "tier 15: next_port handed out $p1 twice"; exit 1; }

# Seconds since the epoch, with fractions, for the dial-deadline arithmetic.
now() { date +%s.%N; }
elapsed() { echo "$2 $1" | awk '{printf "%.2f", $1 - $2}'; }
between() { echo "$1 $2 $3" | awk '{exit !($1 >= $2 && $1 <= $3)}'; }
if ! between 5.10 4.5 6.5 || between 9.00 4.5 6.5; then echo "tier 15: SELF-TEST FAILED -- the interval check"; exit 1; fi

# Makes a TIME_WAIT on port $1 whose original socket had SO_REUSEADDR, then exits
# 0 only if a bind WITHOUT SO_REUSEADDR is refused there (the trap is live).
time_wait_py='
import errno, socket, sys
p = int(sys.argv[1])
l = socket.socket(socket.AF_INET6)
l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
l.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
l.bind(("::", p)); l.listen(1)
c = socket.create_connection(("127.0.0.1", p))
s, _ = l.accept()
s.close()            # the listening side closes first, so its end holds TIME_WAIT
c.recv(1); c.close(); l.close()
q = socket.socket(socket.AF_INET6)
q.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
try:
    q.bind(("::", p))
except OSError as e:
    sys.exit(0 if e.errno == errno.EADDRINUSE else 2)
sys.exit(3)          # bound without SO_REUSEADDR: the TIME_WAIT is no trap
'

# --- the mesh ----------------------------------------------------------------------

ca init-root --out "$work/ca"
usable=""
for d in "$here"/drivers/*.sh; do
  impl=$(basename "$d" .sh)
  if "$d" keygen --id-pub "$work/probe.pub" --id-priv "$work/probe.priv" >/dev/null 2>&1 && [ -s "$work/probe.pub" ]; then
    usable="$usable $impl"
  else
    echo "tier 15: driver $impl unusable on this host -- skipped"
  fi
done
case " $usable " in *" go "*) ref=go ;; *) echo "tier 15: the go reference driver is unusable"; exit 1 ;; esac

issue() { # label driver
  "$here/drivers/$2.sh" keygen --id-pub "$work/$1.pub" --id-priv "$work/$1.priv"
  ca issue --root-priv "$work/ca/root.priv" --root-pub "$work/ca/root.pub" \
    --mesh "$mesh" --label "$1" --key "$work/$1.pub" --days 1 --out "$work/$1.cert.json"
}

listen() { # driver label port out seconds [extra flags...]
  d=$1 l=$2 p=$3 o=$4 s=$5; shift 5
  : > "$o"
  "$here/drivers/$d.sh" listen --port "$p" --mesh "$mesh" --root-pub "$work/ca/root.pub" \
    --cert "$work/$l.cert.json" --id-pub "$work/$l.pub" --id-priv "$work/$l.priv" \
    --out "$o" --seconds "$s" "$@" >"$o.log" 2>&1 &
  echo $!
}
connect() { # driver label host port to seconds message
  "$here/drivers/$1.sh" connect --mesh "$mesh" --root-pub "$work/ca/root.pub" \
    --cert "$work/$2.cert.json" --id-pub "$work/$2.pub" --id-priv "$work/$2.priv" \
    --host "$3" --port "$4" --to "$5" --seconds "$6" --message "$7"
}
delivered() { # out marker -- waits up to 6 s
  i=0
  while [ "$i" -lt 30 ]; do grep -q "$2" "$1" 2>/dev/null && return 0; i=$((i + 1)); sleep 0.2; done
  return 1
}
stop() { kill "$1" 2>/dev/null || true; wait "$1" 2>/dev/null || true; }
# A listener started by `pid=$(listen ...)` runs in a command substitution, so it
# is not this shell's child and `wait` cannot wait for it: the kill is sent and
# wait returns at once. A JVM or a BEAM is still holding its port for a moment
# after that, so anything that needs the port free waits for the LISTEN socket to
# go -- up to 20 s -- and says so by name if it never does.
released() { # port
  i=0
  while [ "$i" -lt 100 ]; do
    [ -z "$(ss -Htln "sport = :$1")" ] && return 0
    i=$((i + 1)); sleep 0.2
  done
  return 1
}

fail=0
bad() { echo "  FAIL [$impl] $*"; fail=1; }
ok() { echo "  ok   [$impl] $*"; }

for impl in $usable; do
  echo "== $impl =="
  issue "one-$impl" "$impl"
  issue "two-$impl" "$ref"
  printf '{"probe":"t15-v4-%s"}' "$impl" > "$work/v4.json"
  printf '{"probe":"t15-v6-%s"}' "$impl" > "$work/v6.json"
  printf '{"probe":"t15-held-%s"}' "$impl" > "$work/held.json"

  # 1-3: a default listener.
  port=$(next_port); out="$work/$impl.out"
  pid=$(listen "$impl" "one-$impl" "$port" "$out" 90)
  if ! wait_bind "$port"; then bad "never bound $port (log: $(tail -3 "$out.log"))"; stop "$pid"; continue; fi

  got=$(backlog_of "$port")
  if [ "$got" = "$want_backlog" ]; then ok "listen backlog $got (host max $somax)"; else bad "listen backlog ${got:-none}, want $want_backlog"; fi

  connect "$ref" "two-$impl" 127.0.0.1 "$port" "one-$impl" 8 "$work/v4.json" >/dev/null 2>&1 || true
  if delivered "$out" "t15-v4-$impl"; then ok "a default listener accepts an IPv4 peer"; else bad "a default listener did not deliver from 127.0.0.1"; fi
  connect "$ref" "two-$impl" ::1 "$port" "one-$impl" 8 "$work/v6.json" >/dev/null 2>&1 || true
  if delivered "$out" "t15-v6-$impl"; then ok "a default listener accepts an IPv6 peer"; else bad "a default listener did not deliver from ::1"; fi

  # A session held open (the send goes to a label nobody holds, so the dialer keeps
  # trying for its whole --seconds), then the accepted socket's timers are read.
  connect "$ref" "two-$impl" 127.0.0.1 "$port" nobody 6 "$work/held.json" >/dev/null 2>&1 &
  held=$!
  sleep 3
  socks=$(ss -Htno state established "sport = :$port")
  if [ -z "$socks" ]; then
    bad "no established socket on $port to read (the keepalive check would be blind)"
  else
    n=$(echo "$socks" | keepalive_lines)
    if [ "$n" = 0 ]; then ok "no keepalive on the socket it accepted"; else bad "the socket it accepted carries a keepalive timer: $socks"; fi
  fi
  wait "$held" 2>/dev/null || true

  # 4: it rebinds its port through TIME_WAIT. The TIME_WAIT is made here, not by
  # killing the node: how and when a runtime dies is not something 3.1 fixes, so
  # a precondition built on the kill measured the runtime's death, not its bind. A listener with SO_REUSEADDR -- as the node's own previous
  # incarnation had -- accepts one connection and closes it first, so its side of
  # that connection sits in TIME_WAIT on the port. The probe then proves the trap
  # bites: a bind WITHOUT SO_REUSEADDR must be refused there, or the rebind below
  # would prove nothing.
  stop "$pid"
  if ! released "$port"; then
    bad "still listening on $port 20 s after it was killed, so the TIME_WAIT check cannot run"
  elif ! python3 -I -c "$time_wait_py" "$port"; then
    bad "could not make a TIME_WAIT that refuses a non-reusing bind on $port, so the rebind below would prove nothing"
  elif [ -z "$(ss -Htan state time-wait "sport = :$port")" ]; then
    bad "no TIME_WAIT on $port after the probe, so the rebind below proves nothing"
  else
    out2="$work/$impl.out2"
    pid=$(listen "$impl" "one-$impl" "$port" "$out2" 30)
    if wait_bind "$port"; then
      connect "$ref" "two-$impl" 127.0.0.1 "$port" "one-$impl" 8 "$work/v4.json" >/dev/null 2>&1 || true
      if delivered "$out2" "t15-v4-$impl"; then ok "rebinds its port through TIME_WAIT and delivers"; else bad "rebound $port but did not deliver"; fi
    else
      bad "could not rebind $port through TIME_WAIT (log: $(tail -3 "$out2.log"))"
    fi
  fi
  stop "$pid"

  # 5: an explicit IPv4 listen address accepts IPv4 and refuses ::1.
  port=$(next_port); out="$work/$impl.out3"
  pid=$(listen "$impl" "one-$impl" "$port" "$out" 30 --listen-host 127.0.0.1)
  if wait_bind "$port"; then
    connect "$ref" "two-$impl" ::1 "$port" "one-$impl" 4 "$work/v6.json" >/dev/null 2>&1 || true
    connect "$ref" "two-$impl" 127.0.0.1 "$port" "one-$impl" 8 "$work/v4.json" >/dev/null 2>&1 || true
    if delivered "$out" "t15-v4-$impl"; then ok "--listen-host 127.0.0.1 accepts IPv4"; else bad "--listen-host 127.0.0.1 did not deliver from 127.0.0.1"; fi
    if grep -q "t15-v6-$impl" "$out"; then bad "--listen-host 127.0.0.1 delivered from ::1"; else ok "--listen-host 127.0.0.1 refuses ::1"; fi
  else
    bad "--listen-host 127.0.0.1 never bound $port (log: $(tail -3 "$out.log"))"
  fi
  stop "$pid"

  # 6a: as a dialer, an IPv6 literal, and no keepalive on the socket it dials.
  port=$(next_port); out="$work/$impl.out4"
  issue "ref-one-$impl" "$ref"
  issue "dial-$impl" "$impl"
  pid=$(listen "$ref" "ref-one-$impl" "$port" "$out" 40)
  if wait_bind "$port"; then
    connect "$impl" "dial-$impl" ::1 "$port" "ref-one-$impl" 8 "$work/v6.json" >/dev/null 2>&1 || true
    if delivered "$out" "t15-v6-$impl"; then ok "dials an IPv6 literal"; else bad "did not deliver dialing ::1"; fi
    connect "$impl" "dial-$impl" 127.0.0.1 "$port" nobody 6 "$work/held.json" >/dev/null 2>&1 &
    held=$!
    sleep 3
    socks=$(ss -Htno state established "dport = :$port")
    if [ -z "$socks" ]; then
      bad "no established socket to $port to read (the keepalive check would be blind)"
    else
      n=$(echo "$socks" | keepalive_lines)
      if [ "$n" = 0 ]; then ok "no keepalive on the socket it dialed"; else bad "the socket it dialed carries a keepalive timer: $socks"; fi
    fi
    wait "$held" 2>/dev/null || true
  else
    bad "the reference listener never bound $port"
  fi
  stop "$pid"

  # 6b: the dial deadline. Start-up time first, against a port nothing listens on
  # (refused at once), then a port whose packets are dropped (never answers).
  shut=$(next_port)
  t0=$(now); connect "$impl" "dial-$impl" 127.0.0.1 "$shut" nobody 20 "$work/v4.json" >/dev/null 2>&1 && rc=0 || rc=$?; t1=$(now)
  base=$(elapsed "$t0" "$t1")
  [ "$rc" != 0 ] || bad "a dial to a closed port reported success"
  hole=$(next_port)
  iptables -A INPUT -i lo -p tcp --dport "$hole" -j DROP
  ip6tables -A INPUT -i lo -p tcp --dport "$hole" -j DROP
  drop_port=$hole
  t0=$(now); connect "$impl" "dial-$impl" 127.0.0.1 "$hole" nobody 20 "$work/v4.json" >/dev/null 2>&1 && rc=0 || rc=$?; t1=$(now)
  iptables -D INPUT -i lo -p tcp --dport "$hole" -j DROP
  ip6tables -D INPUT -i lo -p tcp --dport "$hole" -j DROP
  drop_port=""
  total=$(elapsed "$t0" "$t1")
  dial=$(echo "$total $base" | awk '{printf "%.2f", $1 - $2}')
  if [ "$rc" = 0 ]; then
    bad "a dial into a black hole reported success"
  elif between "$dial" 4.5 6.5; then
    ok "gives up a black-holed dial after ${dial}s (${total}s less ${base}s start-up)"
  else
    bad "gave up a black-holed dial after ${dial}s (${total}s less ${base}s start-up), want 5 s"
  fi
done

if [ "$fail" -ne 0 ]; then
  echo "tier 15: FAILURES present -- an implementation's sockets can be told apart"
  exit 1
fi
echo "tier 15: every usable implementation's sockets behave the same"
