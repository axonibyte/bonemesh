"""The send mark (protocol.md §7, defect D27).

A link's unwritten backlog is bounded by refusing whole messages at the door,
never by making a send wait (D26), and a refused message is queued whole or not
at all.

Most tests here build a link whose writer is a stand-in (`_StuckWriter`): its
transport reports a buffer size the test sets, at the one seam the node reads
(`Node._unwritten`, which asks `writer.transport.get_write_buffer_size()`). That
makes "the link is over the mark" exact and deterministic. What the stand-in
cannot prove is that the real asyncio transport's count is the right thing to
read -- that it grows while a peer is not reading and falls as it drains. The
last test carries that claim, over a real socket to a real node that stops
reading.

What these tests do NOT prove: that two nodes under load settle at the mark.
The flood test in test_sendlock.py carries that.
"""

import asyncio
import dataclasses

from bonemesh import message
from bonemesh.chunk import MAX_SEGMENT_BYTES, split
from bonemesh.frame import classify, encode
from bonemesh.node import RETRY_QUEUE_MAX, Node, _Link
from bonemesh.transport import Transport
from tests.conftest import until

KEY_A = bytes(32)
KEY_B = bytes([1]) * 32


class _StuckTransport:
    def __init__(self) -> None:
        self.buffered = 0

    def get_write_buffer_size(self) -> int:
        return self.buffered

    def abort(self) -> None:
        pass


class _StuckWriter:
    """A writer nobody drains: every write stays counted as unwritten."""

    def __init__(self) -> None:
        self.transport = _StuckTransport()
        self.frames: list[bytes] = []
        self.dead = False

    def write(self, b: bytes) -> None:
        if self.dead:
            raise ConnectionResetError("link is dead")
        self.frames.append(b)
        self.transport.buffered += len(b)

    def close(self) -> None:
        pass


def _bare(issue, **tun) -> Node:
    n = Node(issue("self"))
    n.tun = dataclasses.replace(n.tun, retry_max_ms=100000, **tun)
    return n


def _link(n: Node, label: str) -> _StuckWriter:
    w = _StuckWriter()
    n.links[label] = _Link(None, w, Transport(KEY_A, KEY_B), True, "th")
    n.table.observe_neighbor(label, 1)
    return w


def _opened(w: _StuckWriter) -> list[dict]:
    """The inner messages written to w, opened with the mirror session."""
    peer = Transport(KEY_B, KEY_A)
    out = []
    for raw in w.frames:
        carrier, err = classify(raw, 1 << 20)
        assert err is None, err
        out.append(peer.open(carrier))
    return out


def _over_the_mark(n: Node, w: _StuckWriter) -> None:
    n.tun = dataclasses.replace(n.tun, send_hwm_bytes=1)
    w.transport.buffered += len(b"backlog")
    assert n._unwritten(n.links[next(k for k, v in n.links.items() if v.writer is w)]) >= 1, \
        "precondition: the link is not over the mark"


def _multi(k: int):
    p = {"pad": "x" * ((k - 1) * MAX_SEGMENT_BYTES + 100)}
    assert len(split("d" * 32, "self", "peer", message.DEFAULT_TTL, p)) == k, \
        f"precondition: payload is not {k} segments"
    return p


def _fill(n: Node, dest: str, count: int) -> None:
    for i in range(count):
        n._enqueue_retry(message.data(f"{i:032d}", "self", dest, message.DEFAULT_TTL, {}))
    assert len(n.pending[dest]) == count, "precondition: queue not filled"


def test_below_the_mark_the_whole_message_goes(issue):
    # Admission is decided once per message, so a message is never split across
    # the mark even though its first segment crosses it.
    n = _bare(issue, send_hwm_bytes=1)
    w = _link(n, "peer")
    _, ok = n.send_mid("peer", _multi(3))
    assert ok, "a send below the mark was refused"
    assert n.pending.get("peer", []) == [], "segments went to the retry queue instead of the link"
    assert len(w.frames) == 3, f"only {len(w.frames)} of 3 segments reached the link"


def test_over_the_mark_the_whole_message_waits_and_nothing_is_written(issue):
    n = _bare(issue)
    w = _link(n, "peer")
    _over_the_mark(n, w)
    before = len(w.frames)
    _, ok = n.send_mid("peer", _multi(3))
    assert not ok, "a send over the mark reported it was handed to the link"
    assert len(w.frames) == before, "the link took part of a message refused at the mark"
    assert len(n.pending["peer"]) == 3, "the retry queue does not hold the whole message"


def test_a_zero_mark_admits_every_send(issue):
    n = _bare(issue)
    w = _link(n, "peer")
    _over_the_mark(n, w)
    n.tun = dataclasses.replace(n.tun, send_hwm_bytes=0)
    assert n.send("peer", {"x": 1}), "a send was refused with the mark disabled"


def test_broadcast_is_held_to_the_mark(issue):
    n = _bare(issue)
    w = _link(n, "peer")
    _over_the_mark(n, w)
    before = len(w.frames)
    assert n.broadcast({"x": 1}) == 0, "broadcast reported a send over the mark as handed on"
    assert len(w.frames) == before and len(n.pending["peer"]) == 1


def test_a_message_the_queue_cannot_hold_whole_is_refused_and_reported(issue):
    n = _bare(issue)
    acks: list = []
    n.on_ack(acks.append)
    w = _link(n, "peer")
    _over_the_mark(n, w)
    _fill(n, "peer", RETRY_QUEUE_MAX - 1)
    mid, ok = n.send_mid("peer", _multi(2))
    assert not ok
    assert len(n.pending["peer"]) == RETRY_QUEUE_MAX - 1, \
        "part of a message the queue could not hold whole was kept"
    assert [a for a in acks if a["reason"] == "queue-full"] == [{
        "type": "nak", "mid": mid, "hop": "self", "reason": "queue-full",
        "to": "self", "from": "self", "ttl": message.DEFAULT_TTL,
    }], f"the refusal was not reported to the origin: {acks}"


def test_a_link_that_fails_during_the_send_queues_the_rest_as_one_unit(issue):
    n = _bare(issue)
    acks: list = []
    n.on_ack(acks.append)
    w = _link(n, "peer")
    w.dead = True  # routed, but every write now raises
    _fill(n, "peer", RETRY_QUEUE_MAX - 1)
    _, ok = n.send_mid("peer", _multi(2))
    assert not ok
    assert len(n.pending["peer"]) == RETRY_QUEUE_MAX - 1, \
        "the dead-link path queued part of a message"
    assert [a["reason"] for a in acks] == ["queue-full"]

    # And with room, all of it is queued.
    n.pending.clear()
    n.send_mid("peer", _multi(3))
    assert len(n.pending["peer"]) == 3


def test_a_retry_waits_while_its_link_is_over_the_mark(issue):
    n = _bare(issue)
    w = _link(n, "peer")
    _over_the_mark(n, w)
    _fill(n, "peer", 1)
    before = len(w.frames)
    n._drain_retries(message_now() + 10000)
    assert len(n.pending.get("peer", [])) == 1, "a retry was drained onto a link over the mark"
    assert len(w.frames) == before, "a retry wrote to a link over the mark"

    n.tun = dataclasses.replace(n.tun, send_hwm_bytes=0)
    n._drain_retries(message_now() + 100000)
    assert "peer" not in n.pending, "a retry was not sent once its link was under the mark"


def message_now() -> int:
    from bonemesh.node import _now_ms
    return _now_ms()


def test_relayed_data_over_the_mark_is_dropped_and_naked_congested(issue):
    # Both sides: the onward link got nothing, and the origin got the nak.
    n = _bare(issue)
    nxt = _link(n, "next")
    origin = _link(n, "origin")
    _over_the_mark(n, nxt)
    before = len(nxt.frames)
    mid = "e" * 32
    n._handle_data(message.data(mid, "origin", "next", message.DEFAULT_TTL, {"x": 1}))
    assert len(nxt.frames) == before, "a relayed segment went onto a link over the mark"
    got = _opened(origin)
    assert len(got) == 1, f"the origin was not told its relayed message was dropped: {got}"
    nak = got[0]
    assert (nak["type"], nak["reason"], nak["mid"], nak["hop"]) == \
        ("nak", "congested", mid, "next"), nak


def test_relayed_data_below_the_mark_is_forwarded(issue):
    n = _bare(issue, send_hwm_bytes=1 << 20)
    nxt = _link(n, "next")
    _link(n, "origin")
    n._handle_data(message.data("f" * 32, "origin", "next", message.DEFAULT_TTL, {"x": 1}))
    assert len(nxt.frames) == 1, "a relayed segment below the mark was not forwarded"


def test_control_frames_bypass_the_mark(issue):
    n = _bare(issue)
    w = _link(n, "peer")
    _over_the_mark(n, w)
    before = len(w.frames)
    n._route_control(message.ack_to("ab" * 16, "self", "peer", message.DEFAULT_TTL))
    assert len(w.frames) == before + 1, "an ack was held back by the send mark"


def test_the_mark_reads_the_real_transport_and_clears_as_it_drains(run_async, spawn, issue):
    # The seam the tests above stub, read for real: a peer that stops reading
    # drives the asyncio transport's buffer over the mark, sends are then
    # refused, and once the peer reads again the count falls and sends go.
    async def body():
        alpha = await spawn(issue("alpha"))
        beta = await spawn(issue("beta"))
        alpha.tun = dataclasses.replace(alpha.tun, send_hwm_bytes=64 * 1024, retry_max_ms=0)
        got: list = []
        beta.on_message(got.append)
        await alpha.connect("127.0.0.1", beta.port())
        assert await until(lambda: "beta" in alpha.links and "alpha" in beta.links)
        beta.links["alpha"].writer.transport.pause_reading()
        link = alpha.links["beta"]
        pad = "x" * 20000
        refused_at = None
        for i in range(5000):
            if not alpha.send("beta", {"i": i, "pad": pad}):
                refused_at = i
                break
            await asyncio.sleep(0)
        assert refused_at is not None, "no send was ever refused while the peer was not reading"
        assert link.writer.transport.get_write_buffer_size() >= 64 * 1024, \
            "a send was refused below the mark"

        beta.links["alpha"].writer.transport.resume_reading()
        assert await until(lambda: link.writer.transport.get_write_buffer_size() == 0, timeout=30), \
            "the transport's buffer never drained"
        assert alpha.send("beta", {"after": True}), "a drained link was refused"
        assert await until(lambda: {"after": True} in got, timeout=30)
        assert len(got) == refused_at + 1, "a message admitted below the mark was lost"

    run_async(body())
