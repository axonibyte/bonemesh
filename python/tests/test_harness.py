"""The suite's own apparatus: what the fixtures promise, proven."""

import socket

import pytest


def test_run_async_kills_spawned_nodes_before_its_loop_ends(run_async, spawn, issue):
    """A connection the node never accepted is closed when the test ends.

    The raw dial completes in the kernel and the coroutine returns without
    yielding, so the node's loop never accepts it. If the nodes were killed only
    after asyncio.run (as the fixture once did), the listener would still be open
    when the loop shut down: the connection would be accepted then, never closed,
    and turn up as an unclosed-socket error at the end of the session, against
    whichever test happened to be running. Killed inside the loop, the listener
    closes and the queued connection is reset, which the client sees here."""
    client = None

    async def body():
        nonlocal client
        alpha = await spawn(issue("alpha"))
        client = socket.create_connection(("127.0.0.1", alpha.port()), timeout=2)

    try:
        run_async(body())
        try:
            got = client.recv(1)
        except ConnectionResetError:
            got = b""
        except (socket.timeout, TimeoutError):
            pytest.fail("the node's listener was still open after run_async returned")
        assert got == b"", f"expected the connection closed, read {got!r}"
    finally:
        if client is not None:
            client.close()
