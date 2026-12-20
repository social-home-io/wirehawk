"""Requests waiting in the native connection pool: who is woken, who fails, and when.

* A connection slot freed on one origin (a failed dial, a closed connection, an
  idle connection that can be evicted) wakes requests of *other* origins that
  waited for a slot under ``Limits(max_connections=)``.
* A dial's failure only fails a request that was already waiting when the dial
  started; once nobody waits for an origin, its dials stop resolving.
* Every request keeps its own connect timeout, also when another request's
  dial is the one it waits for.

Every behaviour is checked on both Client and AsyncClient (the ``kind`` fixture).
"""

from __future__ import annotations

import asyncio
import socket
import threading
import time
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from dataclasses import replace
from typing import Any

import pytest
from test_native_resolver import FakeDNSServer, fake_dns
from wirehawk import ConnectError, ConnectTimeout, PoolTimeout, TotalTimeout
from wirehawk.client import AsyncClient, AsyncResolver, Client, ClientConfig, Limits, Response, Timeout
from wirehawk.http import URL
from wirehawk.web import Application, Request
from wirehawk.web import Response as WebResponse


@pytest.fixture(params=["sync", "async"])
def kind(request: pytest.FixtureRequest) -> str:
    return str(request.param)


class Driver:
    """The same calls on a Client (each in its own worker thread) or an AsyncClient."""

    def __init__(self, kind: str, config: ClientConfig) -> None:
        self.client: Client | AsyncClient = Client(config=config) if kind == "sync" else AsyncClient(config=config)

    def start(self, url: str, **kw: Any) -> asyncio.Task[Response]:
        """Start a GET now."""
        c = self.client

        async def run() -> Response:
            if isinstance(c, Client):
                return await asyncio.to_thread(c.get, url, **kw)
            return await c.get(url, **kw)

        return asyncio.ensure_future(run())

    async def close(self) -> None:
        if isinstance(self.client, Client):
            await asyncio.to_thread(self.client.close)
        else:
            await self.client.aclose()


@asynccontextmanager
async def driver(kind: str, **kw: Any) -> AsyncIterator[Driver]:
    # One pool shard: every request of a test meets in the same native pool
    # (and its max_connections is the whole limit).
    kw["limits"] = replace(kw.get("limits", Limits()), pool_shards=1)
    d = Driver(kind, ClientConfig(trust_env=False, **kw))
    try:
        yield d
    finally:
        await d.close()


async def outcome(task: asyncio.Task[Response], started: float) -> tuple[type[BaseException] | int, float]:
    """(exception type or status code, seconds since ``started``) once ``task`` ends."""
    try:
        r = await task
    except Exception as e:
        return type(e), time.monotonic() - started
    return r.status_code, time.monotonic() - started


def refused_port() -> int:
    """A local port nothing listens on (connects are refused at once)."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def pin_to_loopback(host: str, port: int) -> list[str]:
    return ["127.0.0.1"]


def allow_all(host: str, address: Any, port: int) -> bool:
    return True


@contextmanager
def stalling_server() -> Iterator[int]:
    """Accepts TCP connections and never says a word: a TLS handshake to it hangs."""
    srv = socket.create_server(("127.0.0.1", 0))
    held: list[socket.socket] = []
    stop = threading.Event()

    def accept() -> None:
        srv.settimeout(0.05)
        while not stop.is_set():
            try:
                held.append(srv.accept()[0])
            except OSError:
                continue

    t = threading.Thread(target=accept, daemon=True)
    t.start()
    try:
        yield int(srv.getsockname()[1])
    finally:
        stop.set()
        t.join()
        for s in held:
            s.close()
        srv.close()


# ---------------------------------------------------------------- slots freed on another origin
# How the two origins are reached: plain (IP literals, getaddrinfo), pinned by a
# custom resolver, pinned through address_filter.
ROUTES: dict[str, tuple[tuple[str, str], dict[str, Any]]] = {
    "plain": (("127.0.0.1", "localhost"), {}),
    "resolver": (("a.test", "b.test"), {"resolver": pin_to_loopback}),
    "filter": (("127.0.0.1", "localhost"), {"address_filter": allow_all}),
}


@pytest.mark.parametrize("route", list(ROUTES))
async def test_failed_dial_wakes_requests_for_other_origins(kind: str, route: str) -> None:
    """max_connections=1, two origins: the second origin's request waits for the
    slot held by the first one's dial, and gets it when that dial fails. (It used
    to stay queued until its pool timeout: only the failed dial's own origin was
    looked at again.)"""
    (first, second), extra = ROUTES[route]
    refused = refused_port()
    with stalling_server() as stall:
        async with driver(kind, limits=Limits(max_connections=1), timeout=Timeout(connect=5, pool=5), **extra) as c:
            started = time.monotonic()
            # TLS handshake that never completes: the dial holds the slot until 0.3 s.
            a = c.start(f"https://{first}:{stall}/", timeout=Timeout(connect=0.3, pool=5))
            await asyncio.sleep(0.1)
            b = c.start(f"http://{second}:{refused}/")
            results = await asyncio.gather(outcome(a, started), outcome(b, started))
    assert [r[0] for r in results] == [ConnectTimeout, ConnectError]
    assert results[1][1] < 3.0, results  # a hang lasts pool + connect = 10 s


async def test_many_origins_through_one_shard(kind: str) -> None:
    """The reported case: more distinct pinned origins on one shard than its share
    of max_connections; every request ends with its own error, none with PoolTimeout."""
    with stalling_server() as stall:
        async with driver(
            kind,
            resolver=pin_to_loopback,
            limits=Limits(max_connections=4),
            timeout=Timeout(connect=0.3, pool=5),
        ) as c:
            started = time.monotonic()
            tasks = [c.start(f"https://h{i}.test:{stall}/") for i in range(12)]
            results = await asyncio.gather(*(outcome(t, started) for t in tasks))
    assert {r[0] for r in results} == {ConnectTimeout}
    # Three rounds of four 0.3 s dials; a hang lasts pool + connect = 5.3 s.
    assert max(r[1] for r in results) < 3.5, results


def slow_app() -> Application:
    app = Application()

    @app.get("/slow")
    async def slow(request: Request) -> WebResponse:
        await asyncio.sleep(0.3)
        return WebResponse(text="slow")

    @app.get("/")
    async def index(request: Request) -> WebResponse:
        return WebResponse(text="ok")

    return app


async def test_idle_connection_of_another_origin_makes_room(serve, kind: str) -> None:
    """max_connections=1: a request for another origin waits while the only
    connection is busy, and evicts it as soon as it goes idle (it used to wait
    for its pool timeout: only the idle connection's own origin was looked at)."""
    with serve(slow_app()) as srv:
        port = int(srv.url().rsplit(":", 1)[1])
        async with driver(kind, limits=Limits(max_connections=1), timeout=Timeout(connect=5, pool=5)) as c:
            started = time.monotonic()
            a = c.start(f"http://127.0.0.1:{port}/slow")
            await asyncio.sleep(0.1)
            b = c.start(f"http://localhost:{port}/")
            results = await asyncio.gather(outcome(a, started), outcome(b, started))
    assert [r[0] for r in results] == [200, 200]
    assert results[1][1] < 3.0, results


# ---------------------------------------------------------------- a stale sibling dial
async def test_stale_sibling_dial_fails_no_later_request(kind: str) -> None:
    """Two requests wait for one origin, so it gets two dials. The second request
    leaves, the first dial fails the first request: nobody waits any more, and the
    second dial stops resolving. A request arriving after that is not failed by
    the stale dial (it used to get the stale dial's ConnectTimeout instead of its
    own TotalTimeout)."""
    with fake_dns({"slow.test": "drop"}) as dns:
        resolver = AsyncResolver(nameservers=[dns.address], timeout=0.1, tries=16)
        async with driver(kind, resolver=resolver) as c:
            url = "http://slow.test:1/"
            started = time.monotonic()
            first = c.start(url, timeout=Timeout(connect=1.0, pool=5))
            await asyncio.sleep(0.4)
            # Joins: the origin gets a second dial (with the front request's 1 s connect timeout).
            second = c.start(url, timeout=Timeout(connect=10, pool=5, total=0.2))
            assert (await outcome(second, started))[0] is TotalTimeout
            kind_a, ended_a = await outcome(first, started)
            assert kind_a is ConnectTimeout
            assert 0.9 <= ended_a < 1.3
            # Arrives while the second dial would still have been resolving (until ~1.4 s).
            late = time.monotonic()
            third = c.start(url, timeout=Timeout(connect=10, pool=5, total=1.0))
            kind_c, took_c = await outcome(third, late)
    assert kind_c is TotalTimeout
    assert 0.9 <= took_c < 2.5


async def test_last_waiter_failed_ends_sibling_dial_lookups() -> None:
    """The lookup a sibling dial still makes ends once the last waiter is gone, so
    its lookup slot frees up at once (it used to be held until that dial's own
    deadline). Async only: it watches the pool's lookup slots through the
    internal ``Pool.resolve()``; the sync form is covered above."""
    zones: dict[str, Any] = {f"n{i}.test": "drop" for i in range(255)}
    zones.update({"slow.test": "drop", "late.test": {"a": ["192.0.2.7"]}})
    with fake_dns(zones) as dns:
        resolver = AsyncResolver(nameservers=[dns.address], timeout=0.1, tries=16)
        async with driver("async", resolver=resolver) as c:
            client = c.client
            assert isinstance(client, AsyncClient)
            pool, bridge = client._pool_for(URL("http://slow.test/")), client._loop_bridge()

            def resolve(name: str) -> tuple[Any, asyncio.Future[Any]]:
                fut = bridge.loop.create_future()
                return pool.resolve(name, 30.0, bridge.native, fut), fut

            busy = [resolve(f"n{i}.test") for i in range(255)]  # one lookup slot left
            url = "http://slow.test:1/"
            started = time.monotonic()
            first = c.start(url, timeout=Timeout(connect=1.5, pool=5))  # takes the last slot
            await asyncio.sleep(0.8)
            # A second dial (deadline ~2.3 s), joining the same lookup; its request leaves at ~1 s.
            second = c.start(url, timeout=Timeout(connect=10, pool=5, total=0.2))
            assert (await outcome(second, started))[0] is TotalTimeout
            handle, late = resolve("late.test")  # waits for a lookup slot
            await asyncio.sleep(0.1)
            assert not late.done()
            assert (await outcome(first, started))[0] is ConnectTimeout
            assert await asyncio.wait_for(late, 5) == (["192.0.2.7"], 0)
            resolved_at = time.monotonic() - started
            for h, _ in busy:
                h.cancel()
            await asyncio.gather(*(f for _, f in busy), return_exceptions=True)
            del handle
    assert 1.4 <= resolved_at < 2.0  # first failed at 1.5 s; the stale dial lived until 2.3 s


# ---------------------------------------------------------------- each request's own connect timeout
def _stall_route(name: str, dns: FakeDNSServer) -> tuple[str, dict[str, Any]]:
    if name == "system":
        return "127.0.0.1", {}
    if name == "resolver":
        return "stall.test", {"resolver": pin_to_loopback}
    return "stall.test", {"resolver": AsyncResolver(nameservers=[dns.address])}


@pytest.mark.parametrize("route", ["system", "resolver", "native"])
async def test_each_request_keeps_its_own_connect_timeout(kind: str, route: str) -> None:
    """A request with connect=0.3 queued behind one with connect=1.5 for the same
    origin fails after its own 0.3 s (it used to wait for a dial bounded by the
    other request's 1.5 s). The other request's dial goes on: it still ends at
    its own deadline, not earlier."""
    with fake_dns({"stall.test": {"a": ["127.0.0.1"]}}) as dns, stalling_server() as port:
        host, extra = _stall_route(route, dns)
        url = f"https://{host}:{port}/"
        async with driver(kind, **extra) as c:
            started = time.monotonic()
            slow = c.start(url, timeout=Timeout(connect=1.5, pool=5))
            await asyncio.sleep(0.1)
            joined = time.monotonic()
            quick = c.start(url, timeout=Timeout(connect=0.3, pool=5))
            kind_q, took_q = await outcome(quick, joined)
            assert not slow.done()
            kind_s, took_s = await outcome(slow, started)
    assert kind_q is ConnectTimeout
    assert 0.25 <= took_q < 1.0
    assert kind_s is ConnectTimeout
    assert 1.4 <= took_s < 3.0


@pytest.mark.parametrize("route", ["system", "native"])
async def test_connect_timeout_counts_from_when_a_dial_serves_the_request(kind: str, route: str) -> None:
    """Waiting for a connection slot is the pool timeout's business: a request queued
    behind the per-host limit gets its whole connect timeout once a dial starts for it."""
    with fake_dns({"stall.test": {"a": ["127.0.0.1"]}}) as dns, stalling_server() as port:
        host, extra = _stall_route(route, dns)
        url = f"https://{host}:{port}/"
        async with driver(kind, limits=Limits(max_connections_per_host=1), **extra) as c:
            started = time.monotonic()
            first = c.start(url, timeout=Timeout(connect=0.5, pool=5))
            await asyncio.sleep(0.1)
            second = c.start(url, timeout=Timeout(connect=0.5, pool=5))
            results = await asyncio.gather(outcome(first, started), outcome(second, started))
    assert [r[0] for r in results] == [ConnectTimeout, ConnectTimeout]
    assert 0.45 <= results[0][1] < 1.0
    # Its dial started when the first one's ended (~0.5 s): it fails ~0.5 s later.
    assert 0.9 <= results[1][1] < 2.0


async def test_pool_timeout_still_applies_while_no_dial_serves_the_request(kind: str) -> None:
    with stalling_server() as port:
        url = f"https://127.0.0.1:{port}/"
        async with driver(kind, limits=Limits(max_connections_per_host=1)) as c:
            started = time.monotonic()
            first = c.start(url, timeout=Timeout(connect=3, pool=5))
            await asyncio.sleep(0.1)
            second = c.start(url, timeout=Timeout(connect=0.2, pool=0.2))
            kind_b, took_b = await outcome(second, started)
            first.cancel()
            await asyncio.gather(first, return_exceptions=True)
    assert kind_b is PoolTimeout
    assert took_b < 2.0
