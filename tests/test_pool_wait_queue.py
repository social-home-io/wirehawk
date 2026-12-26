"""Requests that find a connection limit reached wait for the first connection that is free, on whichever I/O thread."""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
import socket
import threading
import time
from collections.abc import AsyncIterator, Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from typing import Any

import pytest
from test_fork import check, run_script
from test_fork import pytestmark as needs_fork
from test_http3_race_limit import silent_http3
from test_pool_spread import queued
from wirehawk import ConnectionClosedError, PoolTimeout, ReadTimeout, TotalTimeout
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, Limits, SyncClient, Timeout
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncStreamResponse,
    HTTP2Config,
    HTTP3Config,
    ProxyResponse,
    Response,
    SyncRequest,
)

VERSIONS = pytest.mark.parametrize(
    "version", [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2, HTTPVersion.HTTP_3], ids=["h1", "h2", "h3"]
)
# Two connections on two threads.
PAIR = pytest.mark.parametrize("limits", [{"max_connections_per_host": 2}, {"max_connections": 2}], ids=["host", "all"])
TWO = {"max_connections": 2}


@dataclass
class Gated:
    """A server whose streamed responses end when the test says so. A connection takes one request at a time."""

    pki: Any
    srv: Any = None
    gates: dict[str, threading.Event] = field(default_factory=lambda: {n: threading.Event() for n in "abc"})
    seen: list[str] = field(default_factory=list)  # the queries of the short requests, as they arrived
    ports: dict[str, int] = field(default_factory=dict)  # which connection has which streamed response

    def url(self, path: str = "/", host: str = "127.0.0.1") -> str:
        return str(self.srv.url(host=host)) + path

    def config(
        self, limits: dict[str, int], version: HTTPVersion = HTTPVersion.HTTP_1_1, **options: Any
    ) -> ClientConfig:
        """Every name is this machine."""
        return ClientConfig(
            trust_env=False,
            io_threads=2,
            http_version=version,
            tls=self.pki.client_tls(),
            limits=Limits(**{"pool_shards": 2, **limits}),
            **{"timeout": Timeout(pool=8), "resolver": lambda host, port: ["127.0.0.1"], **options},
        )

    @contextmanager
    def full(self, c: SyncClient) -> Iterator[dict[str, Iterator[bytes]]]:
        """Both connections have a streamed response."""
        with contextlib.ExitStack() as stack:
            streams = {}
            for name in "ab":
                streams[name] = stack.enter_context(c.stream("GET", self.url(f"/hold/{name}"))).iter_bytes()
                assert next(streams[name]) == b"a"
            yield streams

    @contextlib.asynccontextmanager
    async def full_async(self, c: AsyncClient) -> AsyncIterator[dict[str, AsyncIterator[bytes]]]:
        async with contextlib.AsyncExitStack() as stack:
            streams = {}
            for name in "ab":
                r = await stack.enter_async_context(c.stream("GET", self.url(f"/hold/{name}")))
                streams[name] = r.iter_bytes()
                assert await anext(streams[name]) == b"a"
            yield streams


@pytest.fixture
def gated(serve: Any, pki: Any, request: pytest.FixtureRequest) -> Iterator[Gated]:
    app, state = Application(), Gated(pki)

    @app.get("/")
    async def small(request: AsyncRequest) -> Response:
        state.seen.append(request.query_string)
        return Response(text=str(request.remote_address.port))

    @app.post("/")
    async def upload(request: AsyncRequest) -> Response:
        return Response(text=(await request.read()).decode())

    @app.get("/hold/{name}")
    async def hold(request: AsyncRequest) -> AsyncStreamResponse:
        name = request.match_info["name"]
        state.ports[name] = request.remote_address.port
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        await resp.write(b"a")
        while not state.gates[name].is_set():
            await asyncio.sleep(0.002)
        await resp.write(b"b")
        return resp

    options: dict[str, Any] = {"http2": HTTP2Config(max_concurrent_streams=1)}
    if "version" in request.fixturenames and request.getfixturevalue("version") is HTTPVersion.HTTP_3:
        app.config = replace(app.config, http3=HTTP3Config(max_streams_bidi=1))
        options = {"tls": pki.server_tls(), "http3": True}
    with serve(app, **options) as state.srv:
        try:
            yield state
        finally:
            for gate in state.gates.values():
                gate.set()


def connections(c: AsyncClient | SyncClient) -> list[int]:
    return [p.connection_count for p in c._pool._groups[None].pools]


def until(condition: Callable[[], bool]) -> None:
    end = time.monotonic() + 8
    while not condition():
        assert time.monotonic() < end
        time.sleep(0.002)


async def until_async(condition: Callable[[], bool]) -> None:
    async with asyncio.timeout(8):
        while not condition():
            await asyncio.sleep(0.002)


# ------------------------------------------------------------------ the first connection that is free


@VERSIONS
@PAIR
@pytest.mark.parametrize("first", ["a", "b"])
def test_the_first_free_connection_sync(gated, version, limits, first):
    """Both threads have a stream. The request goes on with the one that ends first, while the other one lasts."""
    with (
        SyncClient(config=gated.config(limits, version)) as c,
        ThreadPoolExecutor(1) as threads,
        gated.full(c) as streams,
    ):
        answer = threads.submit(c.get, gated.url())
        until(lambda: queued(c) == 1)
        gated.gates[first].set()
        assert b"".join(streams[first]) == b"b"
        assert answer.result(timeout=8).text == str(gated.ports[first])
        assert queued(c) == 0
        assert connections(c) == [1, 1]


@VERSIONS
@PAIR
@pytest.mark.parametrize("first", ["a", "b"])
async def test_the_first_free_connection_async(gated, version, limits, first):
    async with AsyncClient(config=gated.config(limits, version)) as c, gated.full_async(c) as streams:
        answer = asyncio.create_task(c.get(gated.url()))
        await until_async(lambda: queued(c) == 1)
        gated.gates[first].set()
        assert b"".join([chunk async for chunk in streams[first]]) == b"b"
        async with asyncio.timeout(8):
            assert (await answer).text == str(gated.ports[first])
        assert queued(c) == 0
        assert connections(c) == [1, 1]


HOSTS = ["one.test", "two.test", "one.test", "three.test", "two.test", "one.test"]


def test_in_order_across_hosts_sync(gated):
    """An idle connection to one host gives way to the request for another one that has waited longest."""
    with SyncClient(config=gated.config(TWO)) as c, ThreadPoolExecutor(len(HOSTS)) as threads, gated.full(c):
        answers = []
        for n, host in enumerate(HOSTS):
            answers.append(threads.submit(c.get, gated.url(f"/?{n}", host), fresh_connection=n == 2))
            until(lambda n=n: queued(c) == n + 1)
        gated.gates["b"].set()
        assert [a.result().status_code for a in answers] == [200] * len(HOSTS)
        assert gated.seen == [str(n) for n in range(len(HOSTS))]
        assert max(connections(c)) == 1


async def test_in_order_across_hosts_async(gated):
    async with AsyncClient(config=gated.config(TWO)) as c, gated.full_async(c):
        answers = []
        for n, host in enumerate(HOSTS):
            answers.append(asyncio.create_task(c.get(gated.url(f"/?{n}", host), fresh_connection=n == 2)))
            await until_async(lambda n=n: queued(c) == n + 1)
        gated.gates["b"].set()
        assert [r.status_code for r in await asyncio.gather(*answers)] == [200] * len(HOSTS)
        assert gated.seen == [str(n) for n in range(len(HOSTS))]
        assert max(connections(c)) == 1


# ------------------------------------------------------------------ what a request takes along, and how it leaves


def test_a_body_waits_too_sync(gated):
    """An iterator isn't asked for anything while its request waits."""
    asked = threading.Event()

    def chunks() -> Iterator[bytes]:
        asked.set()
        yield b"one "
        yield b"two"

    with SyncClient(config=gated.config(TWO)) as c, ThreadPoolExecutor(2) as threads, gated.full(c):
        streamed = threads.submit(c.post, gated.url(), content=chunks())
        whole = threads.submit(c.post, gated.url(), content=b"three")
        until(lambda: queued(c) == 2)
        assert not asked.is_set()
        gated.gates["b"].set()
        assert (streamed.result().text, whole.result().text) == ("one two", "three")


async def test_a_body_waits_too_async(gated):
    asked = asyncio.Event()

    async def chunks() -> AsyncIterator[bytes]:
        asked.set()
        yield b"one "
        yield b"two"

    async with AsyncClient(config=gated.config(TWO)) as c, gated.full_async(c):
        streamed = asyncio.create_task(c.post(gated.url(), content=chunks()))
        whole = asyncio.create_task(c.post(gated.url(), content=b"three"))
        await until_async(lambda: queued(c) == 2)
        assert not asked.is_set()
        gated.gates["b"].set()
        assert ((await streamed).text, (await whole).text) == ("one two", "three")


#: The timeout after `seconds`. A request that the test has to see in the queue gets a whole one.
TIMEOUTS = pytest.mark.parametrize(
    ("timeout", "error"),
    [(lambda seconds: Timeout(pool=seconds), PoolTimeout), (lambda seconds: Timeout(total=seconds), TotalTimeout)],
    ids=["pool", "total"],
)


@TIMEOUTS
def test_a_timeout_in_the_queue_sync(gated, timeout, error):
    """The request behind it takes its place."""
    with SyncClient(config=gated.config(TWO)) as c, ThreadPoolExecutor(2) as threads, gated.full(c):
        with pytest.raises(error):
            c.get(gated.url("/?late"), timeout=timeout(0.1))
        late = threads.submit(c.post, gated.url("/?late"), content=iter([b"never"]), timeout=timeout(1))
        until(lambda: queued(c) == 1)
        answer = threads.submit(c.get, gated.url("/?next"))
        with pytest.raises(error):
            late.result()
        until(lambda: queued(c) == 1)
        gated.gates["b"].set()
        assert answer.result().status_code == 200
        assert gated.seen == ["next"]


@TIMEOUTS
async def test_a_timeout_in_the_queue_async(gated, timeout, error):
    async def chunks() -> AsyncIterator[bytes]:
        yield b"never"

    async with AsyncClient(config=gated.config(TWO)) as c, gated.full_async(c):
        with pytest.raises(error):
            await c.get(gated.url("/?late"), timeout=timeout(0.1))
        late = asyncio.create_task(c.post(gated.url("/?late"), content=chunks(), timeout=timeout(1)))
        await until_async(lambda: queued(c) == 1)
        answer = asyncio.create_task(c.get(gated.url("/?next")))
        with pytest.raises(error):
            await late
        await until_async(lambda: queued(c) == 1)
        gated.gates["b"].set()
        assert (await answer).status_code == 200
        assert gated.seen == ["next"]


async def test_a_request_cancelled_in_the_queue(gated):
    """(A blocking call can't be cancelled. For the sync client this is a timeout, above.)"""
    async with AsyncClient(config=gated.config(TWO)) as c, gated.full_async(c):
        tasks = [asyncio.create_task(c.get(gated.url(f"/?{n}"))) for n in range(3)]
        await until_async(lambda: queued(c) == 3)
        tasks[0].cancel()
        tasks[1].cancel()
        await until_async(lambda: queued(c) == 1)
        gated.gates["b"].set()
        assert (await tasks[2]).status_code == 200
        assert gated.seen == ["2"]
        assert all(
            isinstance(e, asyncio.CancelledError) for e in await asyncio.gather(*tasks[:2], return_exceptions=True)
        )


def test_giving_up_after_the_queue_sync(gated):
    """The request is on another thread than the one it was given to, and leaves its connection there."""
    with SyncClient(config=gated.config(TWO)) as c, ThreadPoolExecutor(1) as threads:
        for name in "ab":  # each thread in turn
            gated.gates = {n: threading.Event() for n in "abc"}
            gated.ports.clear()
            with gated.full(c):
                late = threads.submit(c.get, gated.url("/hold/c"), timeout=Timeout(read=0.2))
                until(lambda: queued(c) == 1)
                gated.gates[name].set()
                with pytest.raises(ReadTimeout):
                    late.result()
                assert gated.ports["c"]
                assert c.get(gated.url()).status_code == 200
                for gate in gated.gates.values():
                    gate.set()


async def test_giving_up_after_the_queue_async(gated):
    async with AsyncClient(config=gated.config(TWO)) as c:
        for name in "ab":
            gated.gates = {n: threading.Event() for n in "abc"}
            gated.ports.clear()
            async with gated.full_async(c):
                late = asyncio.create_task(c.get(gated.url("/hold/c")))
                await until_async(lambda: queued(c) == 1)
                gated.gates[name].set()
                await until_async(lambda: "c" in gated.ports)
                late.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await late
                assert (await c.get(gated.url())).status_code == 200
                for gate in gated.gates.values():
                    gate.set()


@pytest.mark.parametrize("shards", [1, 2])
def test_closing_the_client_sync(gated, shards):
    """No matter where they wait."""
    c = SyncClient(config=gated.config({**TWO, "pool_shards": shards}))
    with ThreadPoolExecutor(3) as threads, gated.full(c):
        answers = [threads.submit(c.get, gated.url()) for _ in range(3)]
        until(lambda: queued(c) + sum(p.inflight for p in c._pool._groups[None].pools) == 3)
        assert queued(c) == (0 if shards == 1 else 3)
        c.close()
        for answer in answers:
            with pytest.raises(ConnectionClosedError):
                answer.result(timeout=8)


@pytest.mark.parametrize("shards", [1, 2])
async def test_closing_the_client_async(gated, shards):
    c = AsyncClient(config=gated.config({**TWO, "pool_shards": shards}))
    async with gated.full_async(c):
        answers = [asyncio.create_task(c.get(gated.url())) for _ in range(3)]
        await until_async(lambda: queued(c) + sum(p.inflight for p in c._pool._groups[None].pools) == 3)
        assert queued(c) == (0 if shards == 1 else 3)
        await c.close()
        for answer in answers:
            with pytest.raises(ConnectionClosedError):
                await answer


@pytest.mark.parametrize("form", ["async", "sync"])
def test_a_forwarded_request_whose_client_leaves(serve, gated, form):
    """It leaves the queue. The next one is forwarded, body included."""
    app = Application()
    c: AsyncClient | SyncClient
    if form == "async":

        @app.route("*", "/")
        async def forward_async(request: AsyncRequest) -> ProxyResponse:
            return ProxyResponse(c, gated.url())
    else:

        @app.route("*", "/")
        def forward_sync(request: SyncRequest) -> ProxyResponse:
            return ProxyResponse(c, gated.url())

    with SyncClient(config=gated.config(TWO)) as sync, serve(app) as front, ThreadPoolExecutor(1) as threads:
        c = sync if form == "sync" else AsyncClient(pool=sync._pool)
        with gated.full(sync), SyncClient(trust_env=False) as user:
            address = (front.url().rsplit("/", 1)[1].split(":")[0], int(front.url().rsplit(":", 1)[1]))
            with socket.create_connection(address) as gone:
                gone.sendall(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1000000\r\n\r\nbegin")
                until(lambda: queued(sync) == 1)
            until(lambda: queued(sync) == 0)
            answer = threads.submit(user.post, front.url(), content=b"x" * 200_000)
            until(lambda: queued(sync) == 1)
            gated.gates["b"].set()
            assert answer.result().text == "x" * 200_000


# ------------------------------------------------------------------ the limits


def test_both_limits_count_on_one_thread_sync(gated):
    """One of four connections is free, and one of two to the last host, but on no thread is there room for both."""
    limits = {"max_connections": 4, "max_connections_per_host": 2}
    for shards in (2, 1):
        with (
            SyncClient(config=gated.config({**limits, "pool_shards": shards})) as c,
            c.stream("GET", gated.url("/hold/a", "one.test")),
            c.stream("GET", gated.url("/hold/a", "two.test")),
            c.stream("GET", gated.url("/hold/a", "three.test")),
        ):
            if shards == 2:
                assert connections(c) == [2, 1]
                with pytest.raises(PoolTimeout):
                    c.get(gated.url(host="three.test"), timeout=Timeout(pool=0.2))
            else:
                assert c.get(gated.url(host="three.test")).status_code == 200


async def test_both_limits_count_on_one_thread_async(gated):
    limits = {"max_connections": 4, "max_connections_per_host": 2}
    for shards in (2, 1):
        async with (
            AsyncClient(config=gated.config({**limits, "pool_shards": shards})) as c,
            c.stream("GET", gated.url("/hold/a", "one.test")),
            c.stream("GET", gated.url("/hold/a", "two.test")),
            c.stream("GET", gated.url("/hold/a", "three.test")),
        ):
            if shards == 2:
                assert connections(c) == [2, 1]
                with pytest.raises(PoolTimeout):
                    await c.get(gated.url(host="three.test"), timeout=Timeout(pool=0.2))
            else:
                assert (await c.get(gated.url(host="three.test"))).status_code == 200


def test_a_background_attempt_gives_way_sync(serve, pki):
    """HTTP/3 is tried in the background with the second connection of a thread. It holds up no request."""
    limits = Limits(max_connections=4, pool_shards=2)
    config = ClientConfig(trust_env=False, io_threads=2, tls=pki.client_tls(), http2=False, http3=True, limits=limits)
    with (
        silent_http3(serve, pki) as (url, end),
        SyncClient(config=config, timeout=Timeout(connect=20, pool=8)) as c,
        ThreadPoolExecutor(1) as threads,
        contextlib.ExitStack() as streams,
    ):
        c.get(url + "/")
        for n in range(4):
            r = streams.enter_context(c.stream("GET", url + "/stream"))
            assert next(iter(r.iter_bytes())) == b"first"
            if n == 0:
                assert connections(c) == [2, 0]  # the attempt is on
        answer = threads.submit(c.get, url + "/")
        until(lambda: queued(c) == 1)
        assert connections(c) == [2, 2]
        end.set()
        assert answer.result().http_version == "HTTP/1.1"


async def test_a_background_attempt_gives_way_async(serve, pki):
    limits = Limits(max_connections=4, pool_shards=2)
    config = ClientConfig(trust_env=False, io_threads=2, tls=pki.client_tls(), http2=False, http3=True, limits=limits)
    with silent_http3(serve, pki) as (url, end):
        async with (
            AsyncClient(config=config, timeout=Timeout(connect=20, pool=8)) as c,
            contextlib.AsyncExitStack() as streams,
        ):
            await c.get(url + "/")
            for n in range(4):
                r = await streams.enter_async_context(c.stream("GET", url + "/stream"))
                assert await anext(aiter(r.iter_bytes())) == b"first"
                if n == 0:
                    assert connections(c) == [2, 0]
            answer = asyncio.create_task(c.get(url + "/"))
            await until_async(lambda: queued(c) == 1)
            assert connections(c) == [2, 2]
            end.set()
            assert (await answer).http_version == "HTTP/1.1"


KEEPALIVE = pytest.mark.parametrize("keepalive", [True, False], ids=["keepalive", "close"])
SMALL_VERSIONS = pytest.mark.parametrize("version", [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2], ids=["h1", "h2"])


def plain_app() -> Application:
    app = Application()

    @app.get("/")
    async def small(request: AsyncRequest) -> Response:
        return Response(text="small")

    return app


@KEEPALIVE
@SMALL_VERSIONS
def test_the_queue_costs_nothing_below_the_limit_sync(serve, version, keepalive):
    """Not even its lock is taken."""
    limits = Limits(max_connections=100, max_connections_per_host=50, pool_shards=2, keepalive=keepalive)
    with (
        serve(plain_app()) as srv,
        SyncClient(trust_env=False, io_threads=2, http_version=version, limits=limits) as c,
    ):
        for _ in range(1000):
            c.get(srv.url() + "/")
        assert c._pool._groups[None]._shards.queue_locks == 0


@KEEPALIVE
@SMALL_VERSIONS
async def test_the_queue_costs_nothing_below_the_limit_async(serve, version, keepalive):
    limits = Limits(max_connections=100, max_connections_per_host=50, pool_shards=2, keepalive=keepalive)
    with serve(plain_app()) as srv:
        async with AsyncClient(trust_env=False, io_threads=2, http_version=version, limits=limits) as c:
            for _ in range(100):
                await asyncio.gather(*(c.get(srv.url() + "/") for _ in range(10)))
            assert c._pool._groups[None]._shards.queue_locks == 0


# ------------------------------------------------------------------ fork()


# Two connections on two threads. The child uses the pool from blocking and from asyncio code.
FORKING = """
import asyncio, threading
from wirehawk.client import AsyncClient, ConnectionPool, Limits, SyncClient

pool = ConnectionPool(trust_env=False, limits=Limits(max_connections=2, pool_shards=2), io_threads=2)
c = SyncClient(pool=pool, timeout=10)

async def asynchronous():
    async with AsyncClient(pool=pool, timeout=10) as other:
        assert (await other.get(URL + "/")).status_code == 200

def child():
    assert not pool._groups
    assert c.get(URL + "/").status_code == 200
    asyncio.run(asynchronous())
"""


@needs_fork
def test_fork_while_requests_wait(gated):
    """The child has a queue of its own, and those that wait in the parent go on there."""
    body = """
got = []
with c.stream("GET", URL + "/hold/a"), c.stream("GET", URL + "/hold/b"):
    queue = pool._groups[None]._shards
    waiting = [threading.Thread(target=lambda: got.append(c.get(URL + "/").status_code)) for _ in range(3)]
    for thread in waiting:
        thread.start()
    while queue.waiting < 3:
        time.sleep(0.01)
    in_child(child)
    assert queue.waiting == 3 and not got
for thread in waiting:
    thread.join()
assert got == [200] * 3
pool.close()
print("done")
"""
    check(run_script(FORKING + body, gated.url("").rstrip("/")))


@needs_fork
@pytest.mark.skipif(hasattr(ctypes.CDLL(None), "__asan_init"), reason="ASan's allocator has locks of its own")
def test_fork_while_the_queue_is_in_use(gated):
    """Any thread may hold its lock at that moment."""
    body = """
stop = threading.Event()
def load():
    while not stop.is_set():
        assert c.get(URL + "/").status_code == 200
busy = [threading.Thread(target=load) for _ in range(6)]
for thread in busy:
    thread.start()
c.get(URL + "/")
for _ in range(5):
    in_child(child)
stop.set()
for thread in busy:
    thread.join()
assert pool._groups[None]._shards.queue_locks
pool.close()
print("done")
"""
    check(run_script(FORKING + body, gated.url("").rstrip("/")))
