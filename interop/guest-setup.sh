#!/bin/sh
# Provisions an ubuntu-26.04 reaper guest with the toolchains the interop suite
# drives, then builds the artifacts that need a build step. Host execution: this
# runs directly on the VM as root, which has network and tc/netem.
#
# Four toolchains come from apt at versions that match the driver and link the
# system OpenSSL 3.5 (so their post-quantum crypto works): OpenJDK 25, Go 1.26,
# PHP 8.5 (+sodium), and Rust. Node 24 comes from NodeSource (apt's Node 22
# bundles an OpenSSL without ML-KEM/ML-DSA). Python 3 comes from apt with uv from
# Astral, because the Python port's post-quantum primitives come from the
# `cryptography` wheel rather than from the stdlib. Erlang/OTP 28 and Elixir come
# as prebuilt, checksum-pinned archives from builds.hex.pm (apt's OTP 27.3 lacks
# the native PQC API), and the install proves ML-DSA works before it counts.
set -eu

export DEBIAN_FRONTEND=noninteractive
log() { echo "guest-setup: $*"; }

log "apt toolchains (java 25, go 1.26, php 8.5 + sodium, rust; netem + iptables)"
# Remove any stale third-party repo a prior run may have added (e.g. an Erlang
# Solutions list with no suite for this Ubuntu codename), so apt-get update is
# clean and idempotent.
rm -f /etc/apt/sources.list.d/erlang-solutions.list
apt-get update -qq
apt-get install -y -qq \
  openjdk-25-jdk-headless golang-go \
  php8.5-cli \
  rustc cargo \
  python3 python3-venv \
  iproute2 iptables build-essential curl ca-certificates gnupg git >/dev/null
# php8.5-cli bundles the sodium extension on Ubuntu (no separate package).

log "node 24 from NodeSource (apt's Node 22 bundles an OpenSSL without ML-KEM/ML-DSA)"
if ! node --version 2>/dev/null | grep -q '^v24'; then
  curl -fsSL https://deb.nodesource.com/setup_24.x | bash - >/dev/null 2>&1
  apt-get install -y -qq nodejs >/dev/null
fi

log "uv (Astral) for the Python port's dependency set"
# The Python node needs ML-KEM-768 and ML-DSA-65/87, which CPython's stdlib does
# not provide; they come from the `cryptography` wheel. uv installs it from a
# committed uv.lock, so the guest gets exactly the audited dependency set. The
# installer is checksum-free by design upstream, so pin the version rather than
# tracking latest, matching how the rest of this file pins toolchains.
if ! command -v uv >/dev/null 2>&1; then
  # `|| true` because this file runs under `set -e` and the fetch is the only
  # command in this branch: without it a network hiccup would abort the whole guest
  # build instead of skipping one implementation. The `command -v` below is the
  # actual error handling -- it logs the omission loudly, the same way the Elixir
  # exclusion is logged rather than silently dropped.
  curl -fsSL https://astral.sh/uv/0.12.0/install.sh \
    | env UV_INSTALL_DIR=/usr/local/bin sh >/dev/null 2>&1 || true
fi
command -v uv >/dev/null 2>&1 || log "WARNING: uv did not install; the Python driver will be skipped and logged"

# Erlang/OTP 28 and Elixir, from builds.hex.pm. The node needs OTP 28 for the
# native ML-DSA/ML-KEM crypto API; ubuntu-26.04 apt ships OTP 27.3, which lacks
# it (:crypto.generate_key(:mldsa65, []) raises). Until 3.4.0 Elixir was left out
# of this guest for that reason, so the netem tiers, the corpus checks and the
# API-surface check ran six implementations here and Elixir's cross-language
# interop rested on a matrix nobody ran routinely. hex.pm now publishes OTP
# built for ubuntu-26.04, so this is a download and not a source build.
#
# Both archives are pinned by version AND by the sha256 hex.pm lists in its own
# builds.txt; a mismatch aborts the guest build rather than installing something
# else. Unlike uv above, a failure here is fatal (set -e), like apt and Node: a
# battery that silently loses an implementation is the defect being fixed.
OTP_VSN=28.5.0.11
OTP_SHA=dd27cb26c2a6985ab82ee1a39f5ea26ad767710b79c3b5389f75f45a1dc6e5e1
ELIXIR_VSN=1.19.7
ELIXIR_SHA=3e76be45d819bc65f238c308ad29bcc91e06effeb6508a92f57dd65f48371e5c
if ! erl -noshell -eval 'io:format("~s",[erlang:system_info(otp_release)]),halt().' 2>/dev/null | grep -q '^28$'; then
  log "erlang/otp $OTP_VSN from builds.hex.pm"
  apt-get install -y -qq unzip >/dev/null
  t=$(mktemp -d)
  curl -fsSL -o "$t/otp.tar.gz" "https://builds.hex.pm/builds/otp/amd64/ubuntu-26.04/OTP-$OTP_VSN.tar.gz"
  echo "$OTP_SHA  $t/otp.tar.gz" | sha256sum -c - >/dev/null
  rm -rf /usr/local/lib/erlang && mkdir -p /usr/local/lib/erlang
  tar xzf "$t/otp.tar.gz" -C /usr/local/lib/erlang --strip-components=1
  (cd /usr/local/lib/erlang && ./Install -minimal /usr/local/lib/erlang >/dev/null)
  for b in erl erlc escript; do ln -sf "/usr/local/lib/erlang/bin/$b" "/usr/local/bin/$b"; done
  rm -rf "$t"
fi
if ! elixir --version 2>/dev/null | grep -q "^Elixir $ELIXIR_VSN "; then
  log "elixir $ELIXIR_VSN (otp-28) from builds.hex.pm"
  t=$(mktemp -d)
  curl -fsSL -o "$t/elixir.zip" "https://builds.hex.pm/builds/elixir/v$ELIXIR_VSN-otp-28.zip"
  echo "$ELIXIR_SHA  $t/elixir.zip" | sha256sum -c - >/dev/null
  rm -rf /usr/local/lib/elixir && mkdir -p /usr/local/lib/elixir
  unzip -q "$t/elixir.zip" -d /usr/local/lib/elixir
  for b in elixir elixirc iex mix; do ln -sf "/usr/local/lib/elixir/bin/$b" "/usr/local/bin/$b"; done
  rm -rf "$t"
fi
# The point of OTP 28 is the PQC API, so prove it rather than trusting a version
# string: an OTP whose crypto NIF links an OpenSSL without ML-DSA would install
# cleanly and then fail every handshake.
erl -noshell -eval 'try crypto:generate_key(mldsa65, []) of {_, _} -> io:format("ok~n") catch C:E -> io:format("~p:~p~n", [C, E]) end, halt().' \
  | grep -qx ok || { log "FATAL: OTP $OTP_VSN installed but crypto cannot generate an ML-DSA-65 key"; exit 1; }
log "otp $OTP_VSN: crypto generates ML-DSA-65 keys"

log "toolchain versions present:"
java -version 2>&1 | head -1 || true
go version 2>/dev/null || true
php -v 2>/dev/null | head -1 || true
rustc --version 2>/dev/null || true
node --version 2>/dev/null || true
python3 --version 2>/dev/null || true
uv --version 2>/dev/null || true
elixir --version 2>/dev/null | tail -1 || true
openssl version || true
tc -V 2>/dev/null || true

log "compiling the Elixir node once, up front"
# Same reason as the binaries below: a cold compile inside a health probe reads
# as an unavailable driver. deps is empty, so this needs no network.
(cd elixir && MIX_ENV=dev mix compile >/dev/null)

log "building the Java jar (node + interop driver) once, up front"
(cd java && ./gradlew --no-daemon --quiet shadowJar)

# Pre-build the compiled interop binaries so the run phase never cold-builds them
# inside a health probe (a slow cold build there reads as an unavailable driver).
# bonemesh-ca provisions the mesh for every tier; bonemesh-inspect is the
# key-log decryptor tier 10 uses.
log "pre-building Go + Rust interop binaries, the CA/inspector tools, and the tier-5 fault peer"
(cd go && GOTOOLCHAIN=local GOFLAGS=-mod=vendor go build -o interop_node ./cmd/interop_node)
(cd go && GOTOOLCHAIN=local GOFLAGS=-mod=vendor go build -o bonemesh-ca ./cmd/bonemesh-ca)
(cd go && GOTOOLCHAIN=local GOFLAGS=-mod=vendor go build -o bonemesh-inspect ./cmd/bonemesh-inspect)
(cd interop/tier5 && GOTOOLCHAIN=local GOFLAGS=-mod=vendor go build -o faultpeer .)
(cd interop/tier7 && GOTOOLCHAIN=local GOFLAGS=-mod=vendor go build -o fuzzer .)
(cd rust && cargo build --offline --quiet --bin interop_node)

# The Python venv is created up front for the same reason: `uv sync` downloading
# and installing cryptography inside a health probe reads as an unavailable
# driver. On a manylinux guest this is a wheel install and takes seconds (unlike
# the from-source build on hosts with no wheel).
log "pre-creating the Python venv from the committed uv.lock"
if command -v uv >/dev/null 2>&1; then
  (cd python && uv sync --locked) || log "WARNING: uv sync failed; the Python driver will be skipped and logged"
else
  log "WARNING: no uv; skipping the Python venv (the driver health-probe will log the skip)"
fi

# Every tier picks its listening ports from 34100 to about 37600, and Linux hands
# out source ports for outgoing connections from 32768-60999 -- the same range.
# free_port only asks whether something LISTENS on a port, so a port held as the
# source of an earlier step's outgoing connection reads as free and the next bind
# fails ("Address already in use"): tier 7 lost its Java node to exactly that on
# port 34902. Reserving the harness's range takes it out of the kernel's choice
# for outgoing connections (both families), so a free listener port is bindable.
# Read back, because a sysctl that silently did not take would leave the flake.
log "reserving the harness's listen ports from the outgoing-connection range"
sysctl -w net.ipv4.ip_local_reserved_ports=34000-38999 >/dev/null
got=$(cat /proc/sys/net/ipv4/ip_local_reserved_ports)
[ "$got" = "34000-38999" ] || { log "FAILED: ip_local_reserved_ports reads '$got', want 34000-38999"; exit 1; }

log "done"
