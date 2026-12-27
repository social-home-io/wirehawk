"""Requests waiting in the native connection pool: who is woken, who fails, and when.

* A connection slot freed on one origin (a failed dial, a closed connection, an
  idle connection that can be evicted) wakes requests of *other* origins that
  waited for a slot under ``Limits(max_connections=)``.
* A dial's failure only fails a request that was already waiting when the dial
  started; once nobody waits for an origin, its dials stop resolving.
* Every request keeps its own connect timeout, also when another request's
  dial is the one it waits for; ``pool`` alone bounds the wait for a slot.
* Origins get connections in the order their requests were queued, and the
  pool forgets origins nobody waits for any more.

Every behaviour is checked on both SyncClient and AsyncClient (the ``kind`` fixture).
"""

from __future__ import annotations

import asyncio
import errno
import resource
import socket
import threading
import time
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass, field, replace
from typing import Any

import pytest
from test_native_resolver import FakeDNSServer, fake_dns
from wirehawk import ConnectError, ConnectTimeout, PoolTimeout, ProxyError, TotalTimeout, _core
from wirehawk.client import (
    AsyncClient,
    ClientConfig,
    HTTPVersion,
    Limits,
    NativeResolver,
    ProxyConfig,
    Response,
    SyncClient,
    Timeout,
)
from wirehawk.http import URL
from wirehawk.web import Application, AsyncRequest
from wirehawk.web import Response as WebResponse


@pytest.fixture(params=["sync", "async"])
def kind(request: pytest.FixtureRequest) -> str:
    return str(request.param)


class Driver:
    """The same calls on a SyncClient (each in its own worker thread) or an AsyncClient."""

    def __init__(self, kind: str, config: ClientConfig) -> None:
        self.client: SyncClient | AsyncClient = (
            SyncClient(config=config) if kind == "sync" else AsyncClient(config=config)
        )

    def start(self, url: str, **kw: Any) -> asyncio.Task[Response]:
        """Start a GET now."""
        c = self.client

        async def run() -> Response:
            if isinstance(c, SyncClient):
                return await asyncio.to_thread(c.get, url, **kw)
            return await c.get(url, **kw)

        return asyncio.ensure_future(run())

    def origins(self) -> int:
        """Origins the native pools keep state for (internal ``Pool.origins``)."""
        return sum(p.origins for g in self.client._pool._groups.values() for p in g.pools)

    async def origins_settle(self, at_most: int) -> int:
        """``origins()`` once it is ``at_most`` or less (the I/O thread forgets an
        origin just after failing its last request), or after 2 s."""
        deadline = time.monotonic() + 2.0
        while self.origins() > at_most and time.monotonic() < deadline:
            await asyncio.sleep(0.01)
        return self.origins()

    async def close(self) -> None:
        if isinstance(self.client, SyncClient):
            await asyncio.to_thread(self.client.close)
        else:
            await self.client.close()


@asynccontextmanager
async def driver(kind: str, *, one_shard: bool = True, **kw: Any) -> AsyncIterator[Driver]:
    # One pool shard by default: every request of a test meets in the same
    # native pool (and its max_connections is the whole limit).
    if one_shard:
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


def test_refused_port_is_reserved(refused_port: int) -> None:
    endpoint = ("127.0.0.1", refused_port)
    with socket.socket() as competitor, pytest.raises(OSError) as error:
        competitor.bind(endpoint)
    assert error.value.errno == errno.EADDRINUSE
    with socket.socket() as probe, pytest.raises(ConnectionRefusedError):
        probe.settimeout(1)
        probe.connect(endpoint)


def pin_to_loopback(host: str, port: int) -> list[str]:
    return ["127.0.0.1"]


def allow_all(host: str, address: Any, port: int) -> bool:
    return True


@contextmanager
def stalling_server(*, accepted: threading.Event | None = None) -> Iterator[int]:
    """Accepts TCP connections and never says a word: a TLS handshake to it hangs."""
    srv = socket.create_server(("127.0.0.1", 0))
    held: list[socket.socket] = []
    stop = threading.Event()

    def accept() -> None:
        srv.settimeout(0.05)
        while not stop.is_set():
            try:
                held.append(srv.accept()[0])
                if accepted is not None:
                    accepted.set()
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
# custom resolver, pinned through address_filter. The scheme and port already
# distinguish the origins. Dial only the reserved address (localhost may try ::1).
ROUTES: dict[str, tuple[tuple[str, str], dict[str, Any]]] = {
    "plain": (("127.0.0.1", "127.0.0.1"), {}),
    "resolver": (("a.test", "b.test"), {"resolver": pin_to_loopback}),
    "filter": (("127.0.0.1", "127.0.0.1"), {"address_filter": allow_all}),
}


@pytest.mark.parametrize("route", list(ROUTES))
async def test_failed_dial_wakes_requests_for_other_origins(kind: str, route: str, refused_port: int) -> None:
    """max_connections=1, two origins: the second origin's request waits for the
    slot held by the first one's dial, and gets it when that dial fails. (It used
    to stay queued until its pool timeout: only the failed dial's own origin was
    looked at again.)"""
    (first, second), extra = ROUTES[route]
    accepted = threading.Event()
    with stalling_server(accepted=accepted) as stall:
        async with driver(kind, limits=Limits(max_connections=1), timeout=Timeout(connect=5, pool=5), **extra) as c:
            started = time.monotonic()
            # TLS handshake that never completes: the dial holds the slot until 0.3 s.
            a = c.start(f"https://{first}:{stall}/", timeout=Timeout(connect=0.3, pool=5))
            assert await asyncio.to_thread(accepted.wait, 2)
            b = c.start(f"http://{second}:{refused_port}/")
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


@pytest.mark.parametrize("target", ["refused", "stalled"])
async def test_many_origins_with_default_shards(kind: str, target: str, refused_port: int) -> None:
    """The reported scenario with the default pool shards (one per engine thread,
    each with its share of max_connections): 50 distinct origins pinned by a
    resolver that takes a moment, connects refused (or 16, stalled for 0.3 s). Every
    request fails with its own connect error. The limit is small enough that a
    shard's share is below the 8 requests the first shard takes before requests
    spread out (as with the default 100 on 16 or more engine threads)."""

    def resolver(host: str, port: int) -> list[str]:
        time.sleep(0.005)
        return ["127.0.0.1"]

    async def async_resolver(host: str, port: int) -> list[str]:
        await asyncio.sleep(0.005)
        return ["127.0.0.1"]

    chosen = resolver if kind == "sync" else async_resolver  # the sync client takes no coroutine function
    with stalling_server() as stall:
        url = f"http://priv{{}}.test:{refused_port}/" if target == "refused" else f"https://priv{{}}.test:{stall}/"
        async with driver(
            kind,
            one_shard=False,
            resolver=chosen,
            limits=Limits(max_connections=8),
            timeout=Timeout(connect=0.3, pool=6),
        ) as c:
            started = time.monotonic()
            # Stalled dials hold their slot for 0.3 s each: fewer, so that they all fit in time.
            tasks = [c.start(url.format(i)) for i in range(50 if target == "refused" else 16)]
            results = await asyncio.gather(*(outcome(t, started) for t in tasks))
    assert {r[0] for r in results} == {ConnectError if target == "refused" else ConnectTimeout}
    assert max(r[1] for r in results) < 4.0, results  # a hang lasts the pool timeout (6 s) or more


def slow_app() -> Application:
    app = Application()

    @app.get("/slow")
    async def slow(request: AsyncRequest) -> WebResponse:
        await asyncio.sleep(0.3)
        return WebResponse(text="slow")

    @app.get("/busy")
    async def busy(request: AsyncRequest) -> WebResponse:
        await asyncio.sleep(0.1)
        return WebResponse(text="busy")

    @app.get("/")
    async def index(request: AsyncRequest) -> WebResponse:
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


@dataclass
class HeldBack:
    url: str
    other: str  # of a server that answers at once
    dials: list[asyncio.Event] = field(default_factory=list)  # to set for each

    async def dialled(self, n: int) -> None:
        async with asyncio.timeout(5):
            while len(self.dials) < n:
                await asyncio.sleep(0.005)


@asynccontextmanager
async def held_back(serve: Any, pki: Any) -> AsyncIterator[HeldBack]:
    """An HTTPS server whose TLS handshakes wait until the test lets them go on."""
    app = Application()

    @app.get("/")
    async def index(request: AsyncRequest) -> WebResponse:
        return WebResponse(text="ok")

    async def pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        while data := await reader.read(65536):
            writer.write(data)
        writer.close()

    async def relay(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        go_on = asyncio.Event()
        held.dials.append(go_on)
        peek = asyncio.create_task(reader.read(65536))
        await go_on.wait()
        up_reader, up_writer = await asyncio.open_connection("127.0.0.1", int(tls.url().rsplit(":", 1)[1]))
        up_writer.write(await peek)
        await asyncio.gather(pipe(reader, up_writer), pipe(up_reader, writer), return_exceptions=True)

    with serve(app, tls=pki.server_tls()) as tls, serve(app) as other:
        front = await asyncio.start_server(relay, "127.0.0.1", 0)
        held = HeldBack(f"https://localhost:{front.sockets[0].getsockname()[1]}/", other.url())
        async with front:
            try:
                yield held
            finally:
                for dial in held.dials:  # what is closed waits for its handlers
                    dial.set()


async def give_up(call: asyncio.Task[Response]) -> None:
    """The end of a request with ``Timeout(total=0.5)``."""
    with pytest.raises(TotalTimeout):
        await asyncio.wait_for(call, 5)


SHORT = Timeout(connect=30, total=0.5)
LONG = Timeout(connect=30, pool=30)


@pytest.mark.parametrize("when", ["before", "after"])
@pytest.mark.parametrize("one_shard", [True, False], ids=["one-shard", "shards"])
async def test_dial_nobody_waits_for_gives_up_its_place(serve, pki, kind: str, one_shard: bool, when: str) -> None:
    """Its request ended while the server left the handshake without an answer. A request for another origin gets the
    place at once, whether it came before that end or after it."""
    shards = 1 if one_shard else 2
    limits = Limits(max_connections=shards, pool_shards=shards)
    async with (
        held_back(serve, pki) as srv,
        driver(kind, one_shard=one_shard, io_threads=shards, tls=pki.client_tls(), limits=limits, timeout=LONG) as d,
    ):
        gone = [d.start(srv.url, timeout=SHORT, fresh_connection=True) for _ in range(shards)]
        await srv.dialled(shards)
        waits = [d.start(srv.other) for _ in range(shards)] if when == "before" else []
        for call in gone:
            await give_up(call)
        waits = waits or [d.start(srv.other) for _ in range(shards)]
        for call in waits:
            assert (await asyncio.wait_for(call, 5)).text == "ok"


async def test_websocket_dial_nobody_waits_for_gives_up_its_place(serve, pki) -> None:
    """The same for a handshake that is cancelled."""
    async with (
        held_back(serve, pki) as srv,
        AsyncClient(config=ClientConfig(trust_env=False, tls=pki.client_tls(), limits=Limits(max_connections=1))) as c,
    ):
        gone = asyncio.create_task(c.websocket(srv.url.replace("https", "wss")))
        await srv.dialled(1)
        waits = asyncio.create_task(c.get(srv.other, timeout=LONG))
        await asyncio.sleep(0.05)
        gone.cancel()
        assert (await asyncio.wait_for(waits, 5)).text == "ok"


async def test_http3_dial_nobody_waits_for_gives_up_its_place(serve, pki, kind: str) -> None:
    app = Application()

    @app.get("/")
    async def index(request: AsyncRequest) -> WebResponse:
        return WebResponse(text="ok")

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as silent, serve(app) as other:
        silent.bind(("127.0.0.1", 0))
        silent.settimeout(5)
        config = {"tls": pki.client_tls(), "http3": True, "limits": Limits(max_connections=1)}
        async with driver(kind, **config, timeout=LONG) as d:
            url = f"https://127.0.0.1:{silent.getsockname()[1]}/"
            gone = d.start(url, timeout=SHORT, http_version=HTTPVersion.HTTP_3)
            assert await asyncio.to_thread(silent.recv, 2000)
            waits = d.start(other.url())
            await give_up(gone)
            assert (await asyncio.wait_for(waits, 5)).text == "ok"


@pytest.mark.parametrize("when", ["before", "after"])
async def test_dial_nobody_waits_for_gives_up_its_place_at_the_host(serve, pki, kind: str, when: str) -> None:
    """Under the limit of the host, for a request that can't use what is being dialled."""
    limits = Limits(max_connections_per_host=1)
    async with held_back(serve, pki) as srv, driver(kind, tls=pki.client_tls(), limits=limits, timeout=LONG) as d:
        gone = d.start(srv.url, timeout=SHORT)
        await srv.dialled(1)
        waits = [d.start(srv.url, fresh_connection=True)] if when == "before" else []
        await give_up(gone)
        waits = waits or [d.start(srv.url, fresh_connection=True)]
        await srv.dialled(2)
        srv.dials[1].set()
        assert (await asyncio.wait_for(waits[0], 5)).text == "ok"


async def test_dial_goes_on_for_a_later_request(serve, pki, kind: str) -> None:
    """While nobody needs its place: the next request for the origin gets it, and then others as an idle one."""
    limits = Limits(max_connections=2)
    async with held_back(serve, pki) as srv, driver(kind, tls=pki.client_tls(), limits=limits, timeout=LONG) as d:
        gone = d.start(srv.url, timeout=SHORT)
        await srv.dialled(1)
        await give_up(gone)
        assert (await asyncio.wait_for(d.start(srv.other), 5)).text == "ok"  # there is room for this one
        later = d.start(srv.url)
        await asyncio.sleep(0.1)
        srv.dials[0].set()
        assert (await asyncio.wait_for(later, 5)).text == "ok"
        assert (await asyncio.wait_for(d.start(srv.url), 5)).text == "ok"
        assert len(srv.dials) == 1


async def test_dial_somebody_waits_for_keeps_its_place(serve, pki, kind: str) -> None:
    """Of two dials for two requests one is given up when one of the requests ends: not the one that began first, which
    the other request has waited for the longest."""
    limits = Limits(max_connections=2)
    config = {"tls": pki.client_tls(), "http2": False, "limits": limits, "timeout": LONG}
    async with held_back(serve, pki) as srv, driver(kind, **config) as d:
        stays = d.start(srv.url)
        await srv.dialled(1)
        gone = d.start(srv.url, timeout=SHORT)
        await srv.dialled(2)
        others = [d.start(srv.other) for _ in range(3)]
        await give_up(gone)
        for call in others:
            assert (await asyncio.wait_for(call, 5)).text == "ok"
        srv.dials[0].set()
        assert (await asyncio.wait_for(stays, 5)).text == "ok"
        assert len(srv.dials) == 2


async def test_connection_nobody_waits_for_any_more_makes_room(serve, pki, kind: str) -> None:
    """Nobody needed its place until it was established: then it is idle, like any other."""
    limits = Limits(max_connections=1)
    async with held_back(serve, pki) as srv, driver(kind, tls=pki.client_tls(), limits=limits, timeout=LONG) as d:
        gone = d.start(srv.url, timeout=SHORT)
        await srv.dialled(1)
        await give_up(gone)
        srv.dials[0].set()
        await asyncio.sleep(0.2)
        assert (await asyncio.wait_for(d.start(srv.url), 5)).text == "ok"
        assert len(srv.dials) == 1
        assert (await asyncio.wait_for(d.start(srv.other), 5)).text == "ok"


async def test_origin_with_a_backlog_does_not_starve_another(serve, kind: str) -> None:
    """max_connections=2, origin A keeps a backlog on both connections; a request
    for origin B queued meanwhile gets a connection before A's requests queued
    after it (it used to wait for its pool timeout while A reused every
    connection that went idle)."""
    with serve(slow_app()) as srv:
        port = int(srv.url().rsplit(":", 1)[1])
        async with driver(kind, limits=Limits(max_connections=2), timeout=Timeout(connect=5, pool=3)) as c:
            stop = False
            served = 0

            async def worker() -> None:
                nonlocal served
                while not stop:
                    await c.start(f"http://127.0.0.1:{port}/busy")
                    served += 1

            workers = [asyncio.ensure_future(worker()) for _ in range(6)]
            await asyncio.sleep(0.35)
            started = time.monotonic()
            b = await outcome(c.start(f"http://localhost:{port}/"), started)
            stop = True
            await asyncio.gather(*workers)
    assert b[0] == 200, b
    # Behind A's requests queued before it: two rounds of 0.1 s on two connections.
    assert b[1] < 1.5, b
    assert served > 0


@pytest.mark.parametrize("way", ["pool", "total", "cancel"])
async def test_origins_that_leave_the_queue_are_forgotten(kind: str, way: str) -> None:
    """Requests for many distinct origins wait for the only slot and leave by their
    pool timeout, their total timeout or cancellation: the pool keeps no state for
    those origins afterwards (it used to keep every one, and scanned them all)."""
    if way == "cancel" and kind == "sync":
        pytest.skip("a blocking call cannot be cancelled; the sync client's counterpart is a timeout")
    timeouts = {"pool": Timeout(connect=5, pool=0.05), "total": Timeout(connect=5, pool=5, total=0.05)}
    with stalling_server() as stall:
        async with driver(kind, limits=Limits(max_connections=1)) as c:
            holder = c.start(f"https://127.0.0.1:{stall}/", timeout=Timeout(connect=30, pool=5))
            await asyncio.sleep(0.1)
            urls = [f"http://127.0.0.1:{20000 + i}/" for i in range(300)]  # never dialled
            if way == "cancel":
                tasks = [c.start(u) for u in urls]
                await asyncio.sleep(0.2)
                for t in tasks:
                    t.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                await asyncio.sleep(0.1)  # the native cancellations run on the I/O thread
            else:
                results = await asyncio.gather(*(outcome(c.start(u, timeout=timeouts[way]), 0.0) for u in urls))
                assert {r[0] for r in results} == {PoolTimeout if way == "pool" else TotalTimeout}
            assert await c.origins_settle(1) == 1  # the holder's origin, nothing else
            holder.cancel()
            await asyncio.gather(holder, return_exceptions=True)


# ---------------------------------------------------------------- a stale sibling dial
async def test_stale_sibling_dial_fails_no_later_request(kind: str) -> None:
    """Two requests wait for one origin, so it gets two dials. The second request
    leaves, the first dial fails the first request: nobody waits any more, and the
    second dial stops resolving. A request arriving after that is not failed by
    the stale dial (it used to get the stale dial's ConnectTimeout instead of its
    own TotalTimeout)."""
    with fake_dns({"slow.test": "drop"}) as dns:
        resolver = NativeResolver(nameservers=[dns.address], timeout=0.1, tries=16)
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
        resolver = NativeResolver(nameservers=[dns.address], timeout=0.1, tries=16)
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
    return "stall.test", {"resolver": NativeResolver(nameservers=[dns.address])}


@pytest.mark.parametrize("order", ["long_first", "short_first"])
@pytest.mark.parametrize("route", ["system", "resolver", "native"])
async def test_each_request_keeps_its_own_connect_timeout(kind: str, route: str, order: str) -> None:
    """Two requests for one origin, connect=1.5 and connect=0.3, the second queued
    0.1 s after the first: each fails at its own connect timeout, counted from
    when it was queued. The shorter one used to wait for a dial bounded by the
    longer one's timeout (long_first), and the longer one was failed by a dial
    bounded by the shorter one's (short_first)."""
    first_t, second_t = (1.5, 0.3) if order == "long_first" else (0.3, 1.5)
    with fake_dns({"stall.test": {"a": ["127.0.0.1"]}}) as dns, stalling_server() as port:
        host, extra = _stall_route(route, dns)
        url = f"https://{host}:{port}/"
        async with driver(kind, **extra) as c:
            started = time.monotonic()
            first = c.start(url, timeout=Timeout(connect=first_t, pool=5))
            await asyncio.sleep(0.1)
            joined = time.monotonic()
            second = c.start(url, timeout=Timeout(connect=second_t, pool=5))
            results = await asyncio.gather(outcome(first, started), outcome(second, joined))
    assert [r[0] for r in results] == [ConnectTimeout, ConnectTimeout]
    for (_, took), want in zip(results, (first_t, second_t), strict=True):
        assert want - 0.05 <= took < want + 0.7, results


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


async def test_timed_out_dial_fails_no_waiter_it_did_not_serve(kind: str) -> None:
    """max_connections_per_host=1, three requests queued before the second dial
    starts: A (connect=0.3), B (connect=0.3), C (connect=2.0). A's dial times out
    and fails A; B's dial starts then and times out at 0.6 s. C, queued before
    B's dial started but never served by a dial yet, is not failed by it: it gets
    its own dial and its own 2 s (it used to get B's ConnectTimeout at 0.6 s)."""
    with stalling_server() as port:
        url = f"https://127.0.0.1:{port}/"
        async with driver(kind, limits=Limits(max_connections_per_host=1)) as c:
            started = time.monotonic()
            a = c.start(url, timeout=Timeout(connect=0.3, pool=5))
            await asyncio.sleep(0.05)
            b = c.start(url, timeout=Timeout(connect=0.3, pool=5))
            await asyncio.sleep(0.05)
            c3 = c.start(url, timeout=Timeout(connect=2.0, pool=5))
            results = await asyncio.gather(outcome(a, started), outcome(b, started), outcome(c3, started))
    assert [r[0] for r in results] == [ConnectTimeout] * 3, results
    assert 0.25 <= results[0][1] < 0.9, results
    assert 0.55 <= results[1][1] < 1.4, results
    assert 2.5 <= results[2][1] < 3.8, results


async def test_pool_timeout_still_applies_while_no_dial_serves_the_request(kind: str) -> None:
    with stalling_server() as port:
        url = f"https://127.0.0.1:{port}/"
        async with driver(kind, limits=Limits(max_connections_per_host=1)) as c:
            first = c.start(url, timeout=Timeout(connect=3, pool=5))
            await asyncio.sleep(0.1)
            queued = time.monotonic()
            # Never dialled (the per-host slot is the first one's): the pool
            # timeout alone bounds the wait, not pool + connect.
            second = c.start(url, timeout=Timeout(connect=3, pool=0.3))
            kind_b, took_b = await outcome(second, queued)
            first.cancel()
            await asyncio.gather(first, return_exceptions=True)
    assert kind_b is PoolTimeout
    assert 0.25 <= took_b < 1.5


# ---------------------------------------------------------------- dials that fail at once
async def test_dial_refused_before_it_starts_fails_only_its_request(kind: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """A dial the connector refuses before starting (an https:// proxy reaching the
    native layer; Python rejects those earlier) reports its failure from a later
    task, not from inside the pool's dispatch, which it would otherwise pull the
    origin out from under (caught by the ASan run of this test)."""
    to_native = ProxyConfig.to_native

    def https_proxy(self: ProxyConfig) -> _core.ProxyOptions:
        o = to_native(self)
        o.scheme = "https"
        return o

    monkeypatch.setattr(ProxyConfig, "to_native", https_proxy)
    async with driver(kind, proxy=ProxyConfig("http://127.0.0.1:1")) as c:
        started = time.monotonic()
        results = await asyncio.gather(*(outcome(c.start(f"http://o{i % 3}.test/"), started) for i in range(6)))
        assert await c.origins_settle(0) == 0
    assert {r[0] for r in results} == {ProxyError}


# ---------------------------------------------------------------- no busy loops
def cpu_seconds() -> float:
    r = resource.getrusage(resource.RUSAGE_SELF)
    return r.ru_utime + r.ru_stime


@contextmanager
def counting_server() -> Iterator[tuple[int, list[int]]]:
    """Accepts TCP connections and closes them at once; counts them."""
    srv = socket.create_server(("127.0.0.1", 0), backlog=4096)
    accepted = [0]
    stop = threading.Event()

    def accept() -> None:
        srv.settimeout(0.05)
        while not stop.is_set():
            try:
                srv.accept()[0].close()
            except OSError:
                continue
            accepted[0] += 1

    t = threading.Thread(target=accept, daemon=True)
    t.start()
    try:
        yield int(srv.getsockname()[1]), accepted
    finally:
        stop.set()
        t.join()
        srv.close()


async def test_zero_connect_timeout_expires_at_once(kind: str) -> None:
    """Timeout(connect=0) means the connect timeout has already expired: one
    ConnectTimeout, at once (a dial bounded by it used to be redialled until
    the pool timeout, opening hundreds of connections)."""
    with counting_server() as (port, accepted):
        async with driver(kind) as c:
            started = time.monotonic()
            got, took = await outcome(
                c.start(f"http://127.0.0.1:{port}/", timeout=Timeout(connect=0, pool=3, read=0.5)), started
            )
        await asyncio.sleep(0.1)
    assert got is ConnectTimeout
    assert took < 1.0
    assert accepted[0] <= 2


async def test_zero_connect_timeout_in_a_multiplexed_dial(pki, kind: str) -> None:
    """HTTP/3 dials are shared (multiplexed): of two requests waiting for one, the
    one with connect=0 fails at once, the other at its own 0.5 s."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as silent:  # QUIC handshake never answered
        silent.bind(("127.0.0.1", 0))
        url = f"https://127.0.0.1:{silent.getsockname()[1]}/"
        async with driver(kind, tls=pki.client_tls(), http3=True) as c:
            started = time.monotonic()
            first = c.start(url, http_version=HTTPVersion.HTTP_3, timeout=Timeout(connect=0.5, pool=3))
            await asyncio.sleep(0.1)
            joined = time.monotonic()
            second = c.start(url, http_version=HTTPVersion.HTTP_3, timeout=Timeout(connect=0, pool=3))
            results = await asyncio.gather(outcome(first, started), outcome(second, joined))
    assert [r[0] for r in results] == [ConnectTimeout, ConnectTimeout]
    assert 0.45 <= results[0][1] < 1.2, results
    assert results[1][1] < 0.3, results


async def test_idle_connection_of_another_version_makes_room(serve, kind: str) -> None:
    """max_connections=1, the origin's only connection is an idle HTTP/1.1 one and
    an HTTP/2-only request arrives: that connection gives way to it. (It used to
    stay, the request waited for its pool timeout and the wake-up spun meanwhile.)"""
    with serve(slow_app()) as srv:
        url = srv.url() + "/"
        async with driver(kind, limits=Limits(max_connections=1), timeout=Timeout(connect=5, pool=3)) as c:
            first = await c.start(url)
            assert first.http_version == "HTTP/1.1"
            cpu, started = cpu_seconds(), time.monotonic()
            got, took = await outcome(c.start(url, http_version=HTTPVersion.HTTP_2), started)
            used = cpu_seconds() - cpu
    assert got == 200, (got, took)
    assert took < 1.5
    assert used < 1.0  # no busy loop while it waits


def make_hold_app(release: threading.Event) -> Application:
    app = Application()

    @app.get("/")
    async def index(request: AsyncRequest) -> WebResponse:
        return WebResponse(text=request.http_version)

    @app.get("/hold")
    async def hold(request: AsyncRequest) -> WebResponse:
        while not release.is_set():
            await asyncio.sleep(0.01)
        return WebResponse(text=request.http_version)

    @app.get("/short")
    async def short(request: AsyncRequest) -> WebResponse:
        await asyncio.sleep(0.5)
        return WebResponse(text=request.http_version, headers={"Connection": "close"})

    return app


@pytest.mark.parametrize("version", [None, HTTPVersion.HTTP_1_1], ids=["auto", "h1"])
async def test_origin_that_spoke_http2_still_dials_http1_one_by_one(serve, kind: str, version: Any) -> None:
    """Over cleartext these requests get HTTP/1.1: one dial does not serve (or time out) all of them."""
    release = threading.Event()
    with serve(make_hold_app(release)) as srv:
        async with driver(kind, limits=Limits(max_connections=1), timeout=Timeout(connect=0.5, pool=8)) as c:
            await c.start(srv.url(), http_version=HTTPVersion.HTTP_2)
            tasks = [c.start(srv.url() + "/short", http_version=HTTPVersion.HTTP_1_1)]  # in place of the HTTP/2 one
            await asyncio.sleep(0.1)
            tasks += [c.start(srv.url() + "/hold", http_version=version) for _ in range(4)]
            await asyncio.sleep(1.5)  # /short closed its connection, the next one is held
            release.set()
            assert [(await t).http_version for t in tasks] == ["HTTP/1.1"] * 5


async def test_dial_starts_no_connect_timeout_of_another_version(serve, pki, kind: str) -> None:
    """The HTTP/2 dial of an older request cannot serve HTTP/1.1 ones: they still wait for a slot."""
    release = threading.Event()
    config: dict[str, Any] = {"http3": False, "tls": pki.client_tls(), "timeout": Timeout(connect=0.7, pool=8)}
    h1 = {"http_version": HTTPVersion.HTTP_1_1}
    with serve(make_hold_app(release), tls=pki.server_tls()) as srv:
        url = srv.url(host="localhost")
        async with driver(kind, limits=Limits(max_connections=2), **config) as c:
            assert (await c.start(url)).http_version == "HTTP/2"
            tasks = [c.start(url + "/hold", **h1), c.start(url + "/short", **h1)]  # no slot left
            await asyncio.sleep(0.2)
            tasks.append(c.start(url + "/hold"))  # dials once /short closed its connection
            await asyncio.sleep(0.1)
            tasks += [c.start(url, **h1) for _ in range(2)]
            await asyncio.sleep(1.5)
            release.set()
            assert [(await t).http_version for t in tasks] == ["HTTP/1.1", "HTTP/1.1", "HTTP/2", "HTTP/1.1", "HTTP/1.1"]
