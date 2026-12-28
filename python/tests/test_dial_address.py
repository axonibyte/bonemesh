"""D29's property, asserted for this port: a peer given by literal IP is dialled
as that IP and never handed to the name resolver.

D29 was an Elixir defect (OTP sends even a literal string through its native
lookup helper, which under load can answer nxdomain). This port holds the
property because asyncio resolves a literal in place
(``base_events._ipaddr_info``) and only falls through to ``getaddrinfo`` for a
name -- but nothing pinned that, so a later change to ``connect`` (an explicit
``loop.getaddrinfo``, say, to log or pick an address family) would bring the
lookup back without a test noticing.

Oracle: ``socket.getaddrinfo`` is counted for the duration of one dial -- every
asyncio lookup goes through it, in the default executor. A dial by literal must
make no call; the control dials the same peer by name and must make at least
one, so a zero means "not looked up" and not "not measured".

What this does NOT prove: anything about hostnames, which are still looked up.
"""
import socket

from tests.conftest import until


def _counting(monkeypatch):
    calls: list = []
    real = socket.getaddrinfo

    def counted(*a, **kw):
        calls.append(a[0] if a else kw.get("host"))
        return real(*a, **kw)

    monkeypatch.setattr(socket, "getaddrinfo", counted)
    return calls


def test_a_literal_ip_is_dialled_without_a_lookup(run_async, spawn, issue, monkeypatch):
    async def body():
        alpha = await spawn(issue("alpha"))
        beta = await spawn(issue("beta"))
        calls = _counting(monkeypatch)
        assert await alpha.connect("127.0.0.1", beta.port()) == "beta"
        assert calls == [], f"dialling a literal IP went through the resolver: {calls}"
        assert await until(lambda: "alpha" in beta.links)

    run_async(body())


def test_control_a_name_is_looked_up_and_the_counter_sees_it(run_async, spawn, issue, monkeypatch):
    async def body():
        alpha = await spawn(issue("alpha"))
        beta = await spawn(issue("beta"))
        calls = _counting(monkeypatch)
        assert await alpha.connect("localhost", beta.port()) == "beta"
        assert "localhost" in calls, f"a dial by name made no counted lookup: {calls}"

    run_async(body())
