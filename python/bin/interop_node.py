#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["bonemesh"]
#
# [tool.uv.sources]
# bonemesh = { path = "..", editable = true }
# ///
"""The Python driver for the language-agnostic interop harness (interop/).

Implements the neutral driver contract (keygen / listen / connect / mesh, plus
caps) over shared, implementation-independent key and certificate files, so the
harness pairs it with any other driver. The node private key is stored as the
32-byte FIPS ML-DSA seed in base64; it never crosses a node boundary, so its
format is this driver's own business (the JS driver stores PKCS#8 DER, PHP stores
base64 PEM).
"""

import asyncio
import base64
import json
import os
import signal
import sys
import time

from bonemesh import cert as certmod
from bonemesh import crypto
from bonemesh.node import Config, Node

# Feature tokens the harness health-probes to gate tier-10 scenarios. No
# "capture": teeing raw wire frames is Go-only by decision #18.
CAPS = "ack nak rekey idle probe-death dial-tiebreak keylog sessions acks"


def parse_flags(args: list[str]) -> dict:
    """Strict --key value pairs walked two at a time, as every driver does.

    A lone trailing --flag is ignored, unknown flags are accepted, last wins.
    """
    out = {}
    i = 0
    while i + 1 < len(args):
        if args[i].startswith("--"):
            out[args[i][2:]] = args[i + 1]
        i += 2
    return out


def read_text(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def append_json_line(path: str, obj) -> None:
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(obj, separators=(",", ":"), ensure_ascii=False) + "\n")


def write_json(path: str, obj) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(obj, separators=(",", ":"), ensure_ascii=False))


def keygen(f: dict) -> int:
    pub, priv = crypto.mldsa65_generate()
    with open(f["id-pub"], "w", encoding="ascii") as fh:
        fh.write(base64.b64encode(pub).decode("ascii"))
    with open(f["id-priv"], "w", encoding="ascii") as fh:
        fh.write(base64.b64encode(priv).decode("ascii"))
    return 0


def config(f: dict) -> Config:
    root_public = base64.b64decode(read_text(f["root-pub"]).strip())
    id_private = base64.b64decode(read_text(f["id-priv"]).strip())
    cert = json.loads(read_text(f["cert"]))
    # The node's own label comes from its certificate, never from a flag.
    # --listen-host is optional on every mode (each one starts a listener);
    # absent, the node binds its default, :: dual-stack (protocol.md §3.1).
    return Config(cert["label"], f["mesh"], root_public, cert, id_private,
                  listen_host=f.get("listen-host"))


def seconds(f: dict) -> float:
    return float(f.get("seconds", 10))


def observe(node: Node, f: dict) -> None:
    """Optional --acks: append each received ack/nak inner as one JSON line."""
    if f.get("acks"):
        node.on_ack(lambda a: append_json_line(f["acks"], a))


def dump_sessions(node: Node, f: dict) -> None:
    if f.get("sessions"):
        write_json(f["sessions"], node.session_info())


async def listen(f: dict) -> int:
    node = await Node.start(config(f), int(f["port"]))
    observe(node, f)
    if f.get("out"):
        node.on_message(lambda payload: append_json_line(f["out"], payload))
    deadline = time.monotonic() + seconds(f)
    while time.monotonic() < deadline:
        dump_sessions(node, f)
        await asyncio.sleep(0.2)
    node.kill()
    return 0


async def connect(f: dict) -> int:
    node = await Node.start(config(f), 0)
    observe(node, f)
    try:
        await node.connect(f["host"], int(f["port"]))
    except Exception as e:
        print(f"connect: {e}", file=sys.stderr)
        node.kill()
        return 1
    payload = json.loads(read_text(f["message"]))
    deadline = time.monotonic() + seconds(f)
    while time.monotonic() < deadline:
        if node.send(f["to"], payload):
            break
        await asyncio.sleep(0.2)
    # Stay up briefly so acks/naks and the session dump can be observed.
    end = time.monotonic() + 1.5
    while time.monotonic() < end:
        dump_sessions(node, f)
        await asyncio.sleep(0.2)
    node.kill()
    return 0


async def mesh(f: dict) -> int:
    """The multi-link mode for the convergence tier.

    Dials several --peers (host:port,host:port), optionally logs delivered payloads
    (--out), repeatedly sends toward a routed destination (--send-to with
    --message), and periodically dumps the routing table (--routes).
    """
    node = await Node.start(config(f), int(f.get("port", 0)))
    observe(node, f)
    if f.get("out"):
        node.on_message(lambda payload: append_json_line(f["out"], payload))
    for peer in [p for p in (f.get("peers") or "").split(",") if p]:
        host, _, port = peer.rpartition(":")
        try:
            await node.connect(host, int(port))
        except Exception as e:
            print(f"mesh: dial {peer} failed: {e}", file=sys.stderr)
    payload = json.loads(read_text(f["message"])) if f.get("message") else None
    deadline = time.monotonic() + seconds(f)
    while time.monotonic() < deadline:
        if f.get("send-to") and payload is not None:
            node.send(f["send-to"], payload)
        if f.get("routes"):
            write_json(f["routes"], node.route_table())
        dump_sessions(node, f)
        await asyncio.sleep(0.5)
    node.kill()
    return 0


async def flood(f: dict) -> int:
    """The pressure arm (tier 14, D27): dial one peer and push --count messages of
    --bytes payload each at it back to back, never waiting, and record what each
    send returned. With --kill-after K the sender aborts its own link's transport
    after the K-th send and keeps sending, which is the link-dead case. The node
    then stays up for the rest of --seconds so the retry queue can drain and acks
    and naks can arrive (--acks). Every observation is one JSON line in --results:
      {"seq": i, "mid": "...", "ok": true|false, "at_ms": t, "phase": "live"|"dead"}
    so the oracle in tier14.sh can account for every message by mid: delivered
    whole, refused with a nak, or (True, then the link died) lost with the link.

    With --stall-pid P the receiver (process P) is stopped (SIGSTOP) once the link
    is up and continued (SIGCONT) after the last send, so the flood meets a
    receiver that reads nothing. Without it, whether the backlog crosses the mark
    depends on how fast the receiver happens to read, and a fast host never
    crosses it -- the live arm then tests no pressure at all.
    """
    node = await Node.start(config(f), 0)
    observe(node, f)
    try:
        await node.connect(f["host"], int(f["port"]))
    except Exception as e:
        print(f"flood connect: {e}", file=sys.stderr)
        node.kill()
        return 1
    count = int(f.get("count", 100)); size = int(f.get("bytes", 50000))
    kill_after = int(f.get("kill-after", 0))
    to = f["to"]; results = f["results"]
    stall = int(f.get("stall-pid", 0))
    if stall:
        os.kill(stall, signal.SIGSTOP)
    try:
        await flood_sends(node, to, results, count, size, kill_after)
    finally:
        if stall:
            os.kill(stall, signal.SIGCONT)
    deadline = time.monotonic() + seconds(f)
    while time.monotonic() < deadline:
        await asyncio.sleep(0.2)
    node.kill()
    return 0


async def flood_sends(node, to: str, results: str, count: int, size: int, kill_after: int) -> None:
    t0 = time.monotonic(); phase = "live"
    for i in range(count):
        if kill_after and i == kill_after:
            link = node.links.get(to.lower())
            if link is not None:
                link.writer.transport.abort()
            # let the loop deliver connection_lost before the next send, as a real
            # link death happens between an application's sends, not inside one
            await asyncio.sleep(0.05)
            phase = "dead"
        mid, ok = node.send_mid(to, {"seq": i, "fill": "x" * size})
        append_json_line(results, {"seq": i, "mid": mid, "ok": ok,
                                   "at_ms": int((time.monotonic() - t0) * 1000), "phase": phase})


def main() -> int:
    argv = sys.argv[1:]
    if not argv:
        print("usage: interop_node <keygen|listen|connect|mesh|flood|caps> [--flag value ...]",
              file=sys.stderr)
        return 2
    mode, rest = argv[0], argv[1:]
    if mode == "caps":
        print(CAPS)
        return 0
    f = parse_flags(rest)
    if mode == "keygen":
        return keygen(f)
    if mode == "listen":
        return asyncio.run(listen(f))
    if mode == "connect":
        return asyncio.run(connect(f))
    if mode == "mesh":
        return asyncio.run(mesh(f))
    if mode == "flood":
        return asyncio.run(flood(f))
    print("usage: interop_node <keygen|listen|connect|mesh|flood|caps> [--flag value ...]",
          file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
