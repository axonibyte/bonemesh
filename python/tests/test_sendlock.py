"""D26: when both ends of a link send at once, neither may wedge the other.

Go, Rust, Java and Elixir wrote each frame from a context that held what the
read side needed (a lock, or the one process that reads), and PHP waited up to
5 s inside a send with its one loop not reading; two such peers flooding each
other stopped draining each other for good. This port never had that shape --
`writer.write` buffers and returns -- so the flood test here is the same oracle
every port now carries, there to keep it that way.

The second test is this port's share of the fix: a close used to flush with no
limit, so a peer that never reads could hold the socket open indefinitely. It
is now aborted after FLUSH_DEADLINE_S, the bound every port's close has.

What these tests do NOT prove: anything about memory. Since 3.3.4 an app send
is refused while its link is over the send mark (D27); test_send_mark.py
carries that bound.
"""

import asyncio
import dataclasses
import socket
import time

from bonemesh import message
from bonemesh.node import FLUSH_DEADLINE_S, Node
from tests.conftest import until


def test_both_ends_sending_at_once_do_not_wedge_the_link(run_async, spawn, issue):
    count = 1500
    pad = "x" * 8000

    async def body():
        alpha = await spawn(issue("alpha"))
        beta = await spawn(issue("beta"))
        # A refused send is resent below, as a caller does (D27); the nodes' own
        # retry queues are off so each payload is delivered exactly once.
        for n in (alpha, beta):
            n.tun = dataclasses.replace(n.tun, retry_max_ms=0)
        at_alpha: list = []
        at_beta: list = []
        alpha.on_message(at_alpha.append)
        beta.on_message(at_beta.append)
        await alpha.connect("127.0.0.1", beta.port())
        assert await until(lambda: "beta" in alpha.links and "alpha" in beta.links)

        async def flood(node, to):
            for i in range(count):
                # Over the send mark (D27) a send is refused rather than made to
                # wait; a caller backs off and sends again.
                while not node.send(to, {"i": i, "pad": pad}):
                    await asyncio.sleep(0.005)
                if i % 50 == 0:
                    await asyncio.sleep(0)  # let the readers run, as real callers do

        await asyncio.gather(flood(alpha, "beta"), flood(beta, "alpha"))
        await until(lambda: len(at_alpha) >= count and len(at_beta) >= count, timeout=120)
        assert (len(at_alpha), len(at_beta)) == (count, count), "link wedged"

    run_async(body())


def test_a_close_gives_up_on_a_peer_that_never_reads(run_async, spawn, issue):
    async def body():
        alpha = await spawn(issue("alpha"))
        # A raw TCP peer that completes nothing and reads nothing would never
        # become a link, so use a real node and stop it reading: pause its
        # transport's reads, which leaves the kernel buffers to fill.
        beta = await spawn(issue("beta"))
        await alpha.connect("127.0.0.1", beta.port())
        assert await until(lambda: "beta" in alpha.links and "alpha" in beta.links)
        beta.links["alpha"].writer.transport.pause_reading()

        link = alpha.links["beta"]
        pad = "y" * 20000
        for i in range(300):
            alpha._send_to_link("beta", message.data(f"{i:032d}", "alpha", "beta", 8, {"pad": pad}))
        await asyncio.sleep(0.3)
        backlog = link.writer.transport.get_write_buffer_size()
        assert backlog > 0, "nothing was queued at close; the test proves nothing"

        start = time.monotonic()
        alpha._close(link)
        closed = await until(lambda: link.writer.transport.get_extra_info("socket") is None
                             or link.writer.transport._sock is None, timeout=FLUSH_DEADLINE_S + 3)
        took = time.monotonic() - start
        assert closed, f"socket still open {took:.1f} s after close; the flush has no deadline"
        assert took >= FLUSH_DEADLINE_S - 0.5, f"gave up after {took:.1f} s, before the deadline"

    run_async(body())
