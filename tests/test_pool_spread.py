"""Which I/O thread serves a request: large bodies spread out, light use shares one, a full one is avoided."""

from __future__ import annotations

import asyncio
import contextlib
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from typing import Any

import h2.config
import h2.connection
import h2.events
import h2.settings
import pytest
from wirehawk import ConnectError, PoolTimeout, TimeoutException, _core
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, Limits, SyncClient, Timeout
from wirehawk.client._pool import PoolGroup, _Shortage
from wirehawk.http import URL
from wirehawk.web import Application, AsyncRequest, AsyncStreamResponse, HTTP2Config, Response, ServerTimeouts

THREADS = 4
MIB = 1024 * 1024
VERSIONS = [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2]
IDS = ["h1", "h2"]


@contextmanager
def running(serve: Any, **options: Any) -> Iterator[Any]:
    app = Application()
    left = threading.Event()  # the client is gone: quiet handlers end

    async def until_left() -> None:
        while not left.is_set():
            await asyncio.sleep(0.02)

    @app.get("/")
    async def small(request: AsyncRequest) -> Response:
        return Response(text="small")

    @app.get("/moved")
    async def moved(request: AsyncRequest) -> Response:
        return Response(status=302, headers={"Location": "/"})

    @app.get("/slow")
    async def slow(request: AsyncRequest) -> Response:
        await asyncio.sleep(0.5)
        return Response(text="slow")

    @app.get("/endless")
    async def endless(request: AsyncRequest) -> AsyncStreamResponse:
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        while True:
            await resp.write(b"x" * 65536)

    @app.get("/burst")
    async def burst(request: AsyncRequest) -> AsyncStreamResponse:
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        await resp.write(b"x" * MIB)
        await until_left()
        return resp

    @app.get("/trickle")
    async def trickle(request: AsyncRequest) -> AsyncStreamResponse:
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        await resp.write(b"x" * MIB)
        while True:
            await resp.write(b"event")
            await asyncio.sleep(0.05)

    @app.get("/events")
    async def events(request: AsyncRequest) -> AsyncStreamResponse:
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        await resp.write(b"first")
        await until_left()
        return resp

    with serve(app, **options) as srv:
        try:
            yield srv
        finally:
            left.set()


def config(version: HTTPVersion = HTTPVersion.HTTP_1_1) -> ClientConfig:
    return ClientConfig(trust_env=False, io_threads=THREADS, http_version=version)


def connections(client: AsyncClient | SyncClient) -> list[int]:
    (group,) = client._pool._groups.values()
    return [p.connection_count for p in group.pools]


def loads(client: AsyncClient | SyncClient) -> list[int]:
    """The load of each thread's pool; empty before the first request."""
    return [p.load for group in client._pool._groups.values() for p in group.pools]


def queued(client: AsyncClient | SyncClient) -> int:
    """Requests that wait for a connection. They belong to no thread yet."""
    return sum(group._shards.waiting for group in client._pool._groups.values())


NONE, OPENS, EVICTS, WAITS, STREAMS = _Shortage


def shortages(c: AsyncClient | SyncClient, url: str, alone: bool = False) -> list[int]:
    u = c._merge_url(url)
    return [p.shortage(u.scheme, u.host, u.effective_port, alone) for p in c._pool._groups[None].pools]


def wait_for(condition: Callable[[], bool]) -> None:
    end = time.monotonic() + 5
    while not condition():
        assert time.monotonic() < end
        time.sleep(0.01)


@pytest.mark.parametrize("version", VERSIONS, ids=IDS)
def test_large_bodies_spread_sync(serve, version):
    stop = threading.Event()

    def download() -> None:
        with c.stream("GET", srv.url() + "/endless") as r:
            for _ in r.iter_bytes():
                if stop.is_set():
                    return

    with running(serve) as srv, SyncClient(config=config(version)) as c:
        threads: list[threading.Thread] = []
        try:
            for n in range(1, THREADS + 1):
                threads.append(threading.Thread(target=download))
                threads[-1].start()
                wait_for(lambda n=n: sum(loads(c)) == n * PoolGroup.SPILL)
            assert loads(c) == [PoolGroup.SPILL] * THREADS
            assert connections(c) == [1] * THREADS
        finally:
            stop.set()
            for thread in threads:
                thread.join()
        wait_for(lambda: not any(loads(c)))


@pytest.mark.parametrize("version", VERSIONS, ids=IDS)
async def test_large_bodies_spread_async(serve, version):
    async def download() -> None:
        async with c.stream("GET", srv.url() + "/endless") as r:
            async for _ in r.iter_bytes():
                pass

    with running(serve) as srv:
        async with AsyncClient(config=config(version)) as c, asyncio.timeout(8):
            tasks = []
            for n in range(1, THREADS + 1):
                tasks.append(asyncio.create_task(download()))
                while sum(loads(c)) != n * PoolGroup.SPILL:
                    await asyncio.sleep(0.01)
            assert loads(c) == [PoolGroup.SPILL] * THREADS
            assert connections(c) == [1] * THREADS
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            while any(loads(c)):
                await asyncio.sleep(0.01)


QUIET = ["/burst", "/trickle", "/endless"]  # goes silent, goes on with little, has a reader that pauses


@pytest.mark.parametrize("path", QUIET)
@pytest.mark.parametrize("version", VERSIONS, ids=IDS)
def test_a_quiet_body_no_longer_counts_sync(serve, version, path):
    """Neither a stream that was busy once nor a reader that pauses is work for the thread."""
    with running(serve) as srv, SyncClient(config=config(version)) as c:
        with c.stream("GET", srv.url() + path) as r:
            chunks, got = r.iter_bytes(), 0
            while got < MIB:
                got += len(next(chunks))
            assert loads(c)[0] == PoolGroup.SPILL
            wait_for(lambda: not any(loads(c)))
            assert c.get(srv.url() + "/").text == "small"
            assert connections(c)[1:] == [0] * (THREADS - 1)


@pytest.mark.parametrize("path", QUIET)
@pytest.mark.parametrize("version", VERSIONS, ids=IDS)
async def test_a_quiet_body_no_longer_counts_async(serve, version, path):
    with running(serve) as srv:
        async with AsyncClient(config=config(version)) as c, asyncio.timeout(8):
            async with c.stream("GET", srv.url() + path) as r:
                chunks, got = r.iter_bytes(), 0
                while got < MIB:
                    got += len(await anext(chunks))
                assert loads(c)[0] == PoolGroup.SPILL
                while any(loads(c)):
                    await asyncio.sleep(0.01)
                assert (await c.get(srv.url() + "/")).text == "small"
                assert connections(c)[1:] == [0] * (THREADS - 1)


@pytest.mark.parametrize("version", VERSIONS, ids=IDS)
def test_a_body_left_early_no_longer_counts_sync(serve, version):
    with running(serve) as srv, SyncClient(config=config(version)) as c:
        with c.stream("GET", srv.url() + "/endless") as r:
            for _ in r.iter_bytes():
                if loads(c)[0] == PoolGroup.SPILL:
                    break
            assert loads(c)[0] == PoolGroup.SPILL
        start = time.monotonic()
        wait_for(lambda: not any(loads(c)))
        assert time.monotonic() - start < 0.8  # at once, not after a quiet interval


@pytest.mark.parametrize("version", VERSIONS, ids=IDS)
async def test_a_body_left_early_no_longer_counts_async(serve, version):
    with running(serve) as srv:
        async with AsyncClient(config=config(version)) as c:
            async with c.stream("GET", srv.url() + "/endless") as r:
                async for _ in r.iter_bytes():
                    if loads(c)[0] == PoolGroup.SPILL:
                        break
                assert loads(c)[0] == PoolGroup.SPILL
            async with asyncio.timeout(0.8):
                while any(loads(c)):
                    await asyncio.sleep(0.01)


def test_light_use_stays_on_one_thread(serve):
    """Quiet event streams and small answers don't open connections on other threads."""
    with running(serve) as srv, SyncClient(config=config()) as c:
        with c.stream("GET", srv.url() + "/events") as r:
            assert next(r.iter_bytes()) == b"first"
            for _ in range(20):
                c.get(srv.url() + "/")
            assert connections(c) == [2] + [0] * (THREADS - 1)


@pytest.mark.parametrize("version", VERSIONS, ids=IDS)
def test_streams_that_start_together_spread_sync(serve, version):
    """None of them has shown yet that it is large."""
    together = threading.Barrier(THREADS)

    def first() -> bytes:
        together.wait()
        with c.stream("GET", srv.url() + "/slow") as r:
            return next(r.iter_bytes())

    with running(serve) as srv, SyncClient(config=config(version)) as c, ThreadPoolExecutor(THREADS) as threads:
        c.get(srv.url() + "/")
        assert [f.result() for f in [threads.submit(first) for _ in range(THREADS)]] == [b"slow"] * THREADS
        assert connections(c) == [1] * THREADS


@pytest.mark.parametrize("version", VERSIONS, ids=IDS)
async def test_streams_that_start_together_spread_async(serve, version):
    async def first() -> bytes:
        async with c.stream("GET", srv.url() + "/slow") as r:
            return await anext(r.iter_bytes())

    with running(serve) as srv:
        async with AsyncClient(config=config(version)) as c:
            assert await asyncio.gather(*(first() for _ in range(THREADS))) == [b"slow"] * THREADS
            assert connections(c) == [1] * THREADS


# Three connections on two threads: 2 + 1.
SMALL = pytest.mark.parametrize(
    "limits", [{"max_connections_per_host": 3}, {"max_connections": 3}], ids=["host", "all"]
)


def small(limits: dict[str, int], version: HTTPVersion = HTTPVersion.HTTP_1_1, **options: Any) -> ClientConfig:
    return ClientConfig(
        trust_env=False, io_threads=2, http_version=version, limits=Limits(**limits), timeout=Timeout(pool=1), **options
    )


def local(limits: dict[str, int]) -> ClientConfig:
    """Every name is this machine."""
    return small(limits, resolver=lambda host, port: ["127.0.0.1"])


@SMALL
def test_a_request_avoids_a_full_thread_sync(serve, limits):
    """Two event streams have all connections of the first thread, whose load is 0."""
    with running(serve) as srv, SyncClient(config=small(limits)) as c:
        with c.stream("GET", srv.url() + "/events") as r:
            next(r.iter_bytes())
            with c.stream("GET", srv.url() + "/events") as other:
                next(other.iter_bytes())
                assert loads(c) == [0, 0]
                for _ in range(3):
                    assert c.get(srv.url() + "/").text == "small"
                assert connections(c) == [2, 1]
        wait_for(lambda: nothing_held(c, srv.url()))


@SMALL
async def test_a_request_avoids_a_full_thread_async(serve, limits):
    with running(serve) as srv:
        async with AsyncClient(config=small(limits)) as c:
            async with (
                c.stream("GET", srv.url() + "/events") as r,
                c.stream("GET", srv.url() + "/events") as other,
            ):
                await anext(r.iter_bytes())
                await anext(other.iter_bytes())
                assert loads(c) == [0, 0]
                for _ in range(3):
                    assert (await c.get(srv.url() + "/")).text == "small"
                assert connections(c) == [2, 1]
            async with asyncio.timeout(5):
                while not nothing_held(c, srv.url()):
                    await asyncio.sleep(0.01)


@SMALL
def test_every_thread_is_full_sync(serve, limits):
    """The request goes on where a request ends, not behind event streams."""
    with running(serve) as srv, SyncClient(config=small(limits)) as c, ThreadPoolExecutor(1) as threads:
        with c.stream("GET", srv.url() + "/events") as r, c.stream("GET", srv.url() + "/events") as other:
            next(r.iter_bytes())
            next(other.iter_bytes())
            slow = threads.submit(c.get, srv.url() + "/slow")
            wait_for(lambda: min(shortages(c, srv.url())) >= WAITS)
            assert c.get(srv.url() + "/").text == "small"
            assert slow.result().text == "slow"
        assert connections(c)[1] == 1


@SMALL
async def test_every_thread_is_full_async(serve, limits):
    with running(serve) as srv:
        async with AsyncClient(config=small(limits)) as c:
            async with (
                c.stream("GET", srv.url() + "/events") as r,
                c.stream("GET", srv.url() + "/events") as other,
            ):
                await anext(r.iter_bytes())
                await anext(other.iter_bytes())
                slow = asyncio.create_task(c.get(srv.url() + "/slow"))
                async with asyncio.timeout(5):
                    while min(shortages(c, srv.url())) < WAITS:
                        await asyncio.sleep(0.01)
                assert (await c.get(srv.url() + "/")).text == "small"
                assert (await slow).text == "slow"
            assert connections(c)[1] == 1


def nothing_held(c: AsyncClient | SyncClient, url: str) -> bool:
    return max(shortages(c, url)) < WAITS


def stuck_on_streams(c: AsyncClient | SyncClient, url: str) -> bool:
    return set(shortages(c, url)) == {STREAMS}


@SMALL
def test_every_thread_has_streams_only_sync(serve, limits):
    """The requests that wait belong to no thread."""
    with running(serve) as srv, SyncClient(config=small(limits)) as c, ThreadPoolExecutor(6) as threads:
        with contextlib.ExitStack() as streams:
            for _ in range(3):
                next(streams.enter_context(c.stream("GET", srv.url() + "/events")).iter_bytes())
            assert stuck_on_streams(c, srv.url())
            waiting = [threads.submit(c.get, srv.url() + "/") for _ in range(6)]
            wait_for(lambda: queued(c) == 6)
            assert loads(c) == [0, 0]
        assert [w.result().text for w in waiting] == ["small"] * 6


@SMALL
async def test_every_thread_has_streams_only_async(serve, limits):
    with running(serve) as srv:
        async with AsyncClient(config=small(limits)) as c:
            async with contextlib.AsyncExitStack() as streams:
                for _ in range(3):
                    r = await streams.enter_async_context(c.stream("GET", srv.url() + "/events"))
                    await anext(r.iter_bytes())
                assert stuck_on_streams(c, srv.url())
                waiting = [asyncio.create_task(c.get(srv.url() + "/")) for _ in range(6)]
                async with asyncio.timeout(5):
                    while queued(c) < 6:
                        await asyncio.sleep(0.01)
                assert loads(c) == [0, 0]
            assert [r.text for r in await asyncio.gather(*waiting)] == ["small"] * 6


# Two connections on two threads.
PAIR = pytest.mark.parametrize("limits", [{"max_connections_per_host": 2}, {"max_connections": 2}], ids=["host", "all"])


def slow_answer(host: str, port: int) -> list[str]:
    time.sleep(0.02)
    return ["127.0.0.1"]


async def slow_answer_async(host: str, port: int) -> list[str]:
    await asyncio.sleep(0.02)
    return ["127.0.0.1"]


def lookups(resolver: Any) -> pytest.MarkDecorator:
    """The addresses of a name are looked up first, for all requests at once."""
    ways = [{}, {"address_filter": lambda host, address, port: True}, {"resolver": resolver}]
    return pytest.mark.parametrize("lookup", ways, ids=["plain", "filter", "resolver"])


@lookups(slow_answer)
@PAIR
def test_requests_that_start_with_a_stream_sync(serve, limits, lookup):
    """The stream's connection isn't open yet, but the thread is taken at once."""
    with running(serve) as srv, SyncClient(config=small(limits, **lookup)) as c, ThreadPoolExecutor(3) as threads:
        url = srv.url(host="localhost")
        for _ in range(5):
            go = threading.Barrier(4)

            def get(go: threading.Barrier = go) -> str:
                go.wait()
                return c.get(url + "/").text

            waiting = [threads.submit(get) for _ in range(3)]
            go.wait()
            with c.stream("GET", url + "/events") as r:
                next(r.iter_bytes())
                assert [w.result() for w in waiting] == ["small"] * 3
            wait_for(lambda: nothing_held(c, url))


@lookups(slow_answer_async)
@PAIR
async def test_requests_that_start_with_a_stream_async(serve, limits, lookup):
    with running(serve) as srv:
        url = srv.url(host="localhost")
        async with AsyncClient(config=small(limits, **lookup)) as c:
            for _ in range(5):
                done = asyncio.Event()

                async def events(done: asyncio.Event = done) -> None:
                    async with c.stream("GET", url + "/events") as r:
                        await anext(r.iter_bytes())
                        await done.wait()

                stream = asyncio.create_task(events())
                try:
                    answers = await asyncio.gather(*(c.get(url + "/") for _ in range(3)))
                    assert [r.text for r in answers] == ["small"] * 3
                finally:
                    done.set()
                    await stream
                async with asyncio.timeout(5):
                    while not nothing_held(c, url):
                        await asyncio.sleep(0.001)


ENDS = pytest.mark.parametrize("end", ["left", "read timeout", "total timeout", "waiting", "refused", "redirect"])


@ENDS
@PAIR
def test_every_end_gives_the_connection_back_sync(serve, limits, end):
    with running(serve) as srv, SyncClient(config=small(limits)) as c, contextlib.ExitStack() as streams:
        url = srv.url()
        if end == "left":
            for _ in range(2):
                with c.stream("GET", url + "/events") as r:
                    next(r.iter_bytes())
        elif end == "redirect":
            assert c.get(url + "/moved", follow_redirects=True).text == "small"
        elif end == "refused":
            with pytest.raises(ConnectError):
                c.get("http://127.0.0.1:9/")
        elif end == "waiting":
            for _ in range(2):
                next(streams.enter_context(c.stream("GET", url + "/events")).iter_bytes())
            with pytest.raises(PoolTimeout):
                c.get(url + "/", timeout=Timeout(pool=0.1))
            streams.close()
        else:
            with pytest.raises(TimeoutException):
                c.get(url + "/slow", timeout=Timeout(read=0.1) if end == "read timeout" else Timeout(total=0.1))
        wait_for(lambda: nothing_held(c, srv.url()))


@ENDS
@PAIR
async def test_every_end_gives_the_connection_back_async(serve, limits, end):
    with running(serve) as srv:
        async with AsyncClient(config=small(limits)) as c, contextlib.AsyncExitStack() as streams:
            url = srv.url()
            if end == "left":
                async with c.stream("GET", url + "/events") as r:
                    await anext(r.iter_bytes())
                with pytest.raises(TimeoutError):
                    async with asyncio.timeout(0.1):  # cancels it
                        await c.get(url + "/slow")
            elif end == "redirect":
                assert (await c.get(url + "/moved", follow_redirects=True)).text == "small"
            elif end == "refused":
                with pytest.raises(ConnectError):
                    await c.get("http://127.0.0.1:9/")
            elif end == "waiting":
                for _ in range(2):
                    r = await streams.enter_async_context(c.stream("GET", url + "/events"))
                    await anext(r.iter_bytes())
                with pytest.raises(PoolTimeout):
                    await c.get(url + "/", timeout=Timeout(pool=0.1))
                await streams.aclose()
            else:
                timeout = Timeout(read=0.1) if end == "read timeout" else Timeout(total=0.1)
                with pytest.raises(TimeoutException):
                    await c.get(url + "/slow", timeout=timeout)
            async with asyncio.timeout(5):
                while not nothing_held(c, srv.url()):
                    await asyncio.sleep(0.01)


@PAIR
def test_one_request_after_the_other_sync(serve, limits):
    """A connection is free again before the caller has the response."""
    with running(serve) as srv, SyncClient(config=small(limits)) as c:
        for _ in range(200):
            c.get(srv.url() + "/")
            with c.stream("GET", srv.url() + "/") as r:
                r.read()
        assert connections(c) == [1, 0]


@PAIR
async def test_one_request_after_the_other_async(serve, limits):
    with running(serve) as srv:
        async with AsyncClient(config=small(limits)) as c:
            for _ in range(200):
                await c.get(srv.url() + "/")
                async with c.stream("GET", srv.url() + "/") as r:
                    await r.read()
            assert connections(c) == [1, 0]


@PAIR
def test_a_multiplexed_connection_with_room_sync(serve, limits):
    """It takes the requests, whatever the limits say about further connections."""
    with running(serve) as srv, SyncClient(config=small(limits, HTTPVersion.HTTP_2)) as c, ThreadPoolExecutor(6) as t:
        for _ in range(2):
            assert [r.text for r in t.map(lambda _: c.get(srv.url() + "/slow"), range(6))] == ["slow"] * 6
        with c.stream("GET", srv.url() + "/events") as r, c.stream("GET", srv.url() + "/events") as other:
            next(r.iter_bytes())
            next(other.iter_bytes())
            assert c.get(srv.url() + "/").text == "small"
        assert connections(c) == [1, 0]


@PAIR
async def test_a_multiplexed_connection_with_room_async(serve, limits):
    with running(serve) as srv:
        async with AsyncClient(config=small(limits, HTTPVersion.HTTP_2)) as c:
            for _ in range(2):
                answers = await asyncio.gather(*(c.get(srv.url() + "/slow") for _ in range(6)))
                assert [r.text for r in answers] == ["slow"] * 6
            async with (
                c.stream("GET", srv.url() + "/events") as r,
                c.stream("GET", srv.url() + "/events") as other,
            ):
                await anext(r.iter_bytes())
                await anext(other.iter_bytes())
                assert (await c.get(srv.url() + "/")).text == "small"
            assert connections(c) == [1, 0]


@lookups(slow_answer)
def test_streams_that_look_up_their_host_together_spread_sync(serve, lookup):
    together = threading.Barrier(2)

    def first() -> bytes:
        together.wait()
        with c.stream("GET", srv.url(host="localhost") + "/slow") as r:
            return next(r.iter_bytes())

    with running(serve) as srv, SyncClient(config=small({}, **lookup)) as c, ThreadPoolExecutor(2) as threads:
        assert [f.result() for f in [threads.submit(first) for _ in range(2)]] == [b"slow"] * 2
        assert connections(c) == [1, 1]


@lookups(slow_answer_async)
async def test_streams_that_look_up_their_host_together_spread_async(serve, lookup):
    async def first() -> bytes:
        async with c.stream("GET", srv.url(host="localhost") + "/slow") as r:
            return await anext(r.iter_bytes())

    with running(serve) as srv:
        async with AsyncClient(config=small({}, **lookup)) as c:
            assert await asyncio.gather(first(), first()) == [b"slow"] * 2
            assert connections(c) == [1, 1]


SHARED = pytest.mark.parametrize("version", [HTTPVersion.HTTP_2, HTTPVersion.HTTP_3], ids=["h2", "h3"])


@contextmanager
def stopping(srv: Any) -> Iterator[None]:
    """The server says goodbye (GOAWAY) and lets its streams go on."""
    thread = threading.Thread(target=srv.server.stop)
    thread.start()
    yield
    assert thread.is_alive()


def tls(pki: Any) -> dict[str, Any]:
    return {"tls": pki.server_tls(), "http3": True, "timeouts": ServerTimeouts(shutdown_grace=5)}


@SHARED
@PAIR
def test_a_connection_after_goaway_is_full_sync(serve, pki, limits, version):
    """It takes no more requests, and the thread may not open another one."""
    with (
        SyncClient(config=small(limits, version, tls=pki.client_tls())) as c,
        running(serve, **tls(pki)) as srv,
        c.stream("GET", srv.url() + "/events") as r,
    ):
        next(r.iter_bytes())
        assert shortages(c, srv.url()) == [NONE, OPENS]
        with stopping(srv):
            wait_for(lambda: shortages(c, srv.url()) == [STREAMS, OPENS])


@SHARED
@PAIR
async def test_a_connection_after_goaway_is_full_async(serve, pki, limits, version):
    async with AsyncClient(config=small(limits, version, tls=pki.client_tls())) as c:
        with running(serve, **tls(pki)) as srv:
            async with c.stream("GET", srv.url() + "/events") as r:
                await anext(r.iter_bytes())
                assert shortages(c, srv.url()) == [NONE, OPENS]
                with stopping(srv):
                    async with asyncio.timeout(5):
                        while shortages(c, srv.url()) != [STREAMS, OPENS]:
                            await asyncio.sleep(0.01)


class Adjustable:
    """An HTTP/2 server that changes how many requests a connection takes. ``/events`` doesn't end."""

    def __init__(self) -> None:
        self.peers: list[tuple[h2.connection.H2Connection, asyncio.StreamWriter]] = []
        self.up = threading.Event()
        self.thread = threading.Thread(target=lambda: asyncio.run(self.run()), daemon=True)

    async def run(self) -> None:
        self.loop, self.done = asyncio.get_running_loop(), asyncio.Event()
        server = await asyncio.start_server(self.handle, "127.0.0.1", 0)
        self.url = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
        self.up.set()
        await self.done.wait()
        server.close()

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=False))
        conn.initiate_connection()
        self.peers.append((conn, writer))
        with contextlib.closing(writer):
            while True:
                writer.write(conn.data_to_send())
                data = await reader.read(65536)
                if not data:
                    return
                for event in conn.receive_data(data):
                    if isinstance(event, h2.events.RequestReceived):
                        conn.send_headers(event.stream_id, [(":status", "200")])
                        conn.send_data(event.stream_id, b"first", end_stream=(b":path", b"/") in event.headers)

    def allow(self, streams: int) -> None:
        def tell() -> None:
            for conn, writer in self.peers:
                conn.update_settings({h2.settings.SettingCodes.MAX_CONCURRENT_STREAMS: streams})
                writer.write(conn.data_to_send())

        self.loop.call_soon_threadsafe(tell)

    def __enter__(self) -> Adjustable:
        self.thread.start()
        assert self.up.wait(5)
        return self

    def __exit__(self, *exc: object) -> None:
        self.loop.call_soon_threadsafe(self.done.set)
        self.thread.join(5)


@PAIR
def test_the_server_changes_how_many_requests_it_takes_sync(limits):
    """Fewer: its thread is full. More: a request that waits goes on."""
    with (
        Adjustable() as srv,
        SyncClient(config=small(limits, HTTPVersion.HTTP_2)) as c,
        ThreadPoolExecutor(4) as threads,
        c.stream("GET", srv.url + "/events") as r,
    ):
        next(r.iter_bytes())
        wait_for(lambda: shortages(c, srv.url) == [NONE, OPENS])
        srv.allow(1)
        wait_for(lambda: shortages(c, srv.url) == [STREAMS, OPENS])
        assert c.get(srv.url + "/").text == "first"
        assert connections(c) == [1, 1]
        with c.stream("GET", srv.url + "/events") as other:
            next(other.iter_bytes())
            srv.allow(1)
            wait_for(lambda: shortages(c, srv.url) == [STREAMS, STREAMS])
            waiting = [threads.submit(c.get, srv.url + "/") for _ in range(4)]
            wait_for(lambda: queued(c) == 4)
            srv.allow(5)
            assert [w.result().text for w in waiting] == ["first"] * 4


@PAIR
async def test_the_server_changes_how_many_requests_it_takes_async(limits):
    async def until(expected: list[int]) -> None:
        while shortages(c, srv.url) != expected:
            await asyncio.sleep(0.01)

    with Adjustable() as srv:
        async with asyncio.timeout(8), AsyncClient(config=small(limits, HTTPVersion.HTTP_2)) as c:
            async with c.stream("GET", srv.url + "/events") as r:
                await anext(r.iter_bytes())
                await until([NONE, OPENS])
                srv.allow(1)
                await until([STREAMS, OPENS])
                assert (await c.get(srv.url + "/")).text == "first"
                assert connections(c) == [1, 1]
                async with c.stream("GET", srv.url + "/events") as other:
                    await anext(other.iter_bytes())
                    srv.allow(1)
                    await until([STREAMS, STREAMS])
                    waiting = [asyncio.create_task(c.get(srv.url + "/")) for _ in range(4)]
                    while queued(c) < 4:
                        await asyncio.sleep(0.01)
                    srv.allow(5)
                    assert [r.text for r in await asyncio.gather(*waiting)] == ["first"] * 4


@PAIR
def test_a_connection_at_its_stream_limit_sync(serve, limits):
    """A place on it is free again before the caller has the response."""
    http2 = HTTP2Config(max_concurrent_streams=2)
    with running(serve, http2=http2) as srv, SyncClient(config=small(limits, HTTPVersion.HTTP_2)) as c:
        with c.stream("GET", srv.url() + "/events") as r:
            next(r.iter_bytes())
            for _ in range(300):
                c.get(srv.url() + "/")
            assert connections(c) == [1, 0]
            with c.stream("GET", srv.url() + "/events") as other:
                next(other.iter_bytes())
                assert shortages(c, srv.url()) == [STREAMS, OPENS]
                assert c.get(srv.url() + "/").text == "small"


@PAIR
async def test_a_connection_at_its_stream_limit_async(serve, limits):
    with running(serve, http2=HTTP2Config(max_concurrent_streams=2)) as srv:
        async with AsyncClient(config=small(limits, HTTPVersion.HTTP_2)) as c:
            async with c.stream("GET", srv.url() + "/events") as r:
                await anext(r.iter_bytes())
                for _ in range(300):
                    await c.get(srv.url() + "/")
                assert connections(c) == [1, 0]
                async with c.stream("GET", srv.url() + "/events") as other:
                    await anext(other.iter_bytes())
                    assert shortages(c, srv.url()) == [STREAMS, OPENS]
                    assert (await c.get(srv.url() + "/")).text == "small"


@PAIR
def test_the_server_chooses_http2_sync(serve, pki, limits):
    """Which version it speaks shows with the first connection."""
    options = {"tls": pki.client_tls()}
    with (
        running(serve, tls=pki.server_tls()) as srv,
        SyncClient(config=small(limits, HTTPVersion.AUTO, **options)) as c,
    ):
        assert c.get(srv.url() + "/").http_version == "HTTP/2"
        with c.stream("GET", srv.url() + "/events") as r, c.stream("GET", srv.url() + "/events") as other:
            next(r.iter_bytes())
            next(other.iter_bytes())
            assert c.get(srv.url() + "/").text == "small"
            assert connections(c) == [1, 0]
            # A connection of its own is another matter.
            assert shortages(c, srv.url(), alone=True) == [WAITS, OPENS]
            assert c.get(srv.url() + "/", fresh_connection=True).text == "small"


@PAIR
async def test_the_server_chooses_http2_async(serve, pki, limits):
    options = {"tls": pki.client_tls()}
    with running(serve, tls=pki.server_tls()) as srv:
        async with AsyncClient(config=small(limits, HTTPVersion.AUTO, **options)) as c:
            assert (await c.get(srv.url() + "/")).http_version == "HTTP/2"
            async with (
                c.stream("GET", srv.url() + "/events") as r,
                c.stream("GET", srv.url() + "/events") as other,
            ):
                await anext(r.iter_bytes())
                await anext(other.iter_bytes())
                assert (await c.get(srv.url() + "/")).text == "small"
                assert connections(c) == [1, 0]
                assert shortages(c, srv.url(), alone=True) == [WAITS, OPENS]
                assert (await c.get(srv.url() + "/", fresh_connection=True)).text == "small"


def test_requests_behind_the_limit_of_their_host_leave_the_others_alone_sync(serve):
    """Two connections for each thread, one of them for each host."""
    limits = {"max_connections": 4, "max_connections_per_host": 2}
    with (
        running(serve) as srv,
        running(serve) as other,
        SyncClient(config=small(limits)) as c,
        ThreadPoolExecutor(6) as threads,
    ):
        with contextlib.ExitStack() as streams:
            for _ in range(2):
                next(streams.enter_context(c.stream("GET", srv.url() + "/events")).iter_bytes())
            waiting = [threads.submit(c.get, srv.url() + "/") for _ in range(6)]
            wait_for(lambda: queued(c) == 6)
            assert shortages(c, srv.url()) == [STREAMS, STREAMS]
            assert shortages(c, other.url()) == [OPENS, OPENS]
        assert [w.result().text for w in waiting] == ["small"] * 6


async def test_requests_behind_the_limit_of_their_host_leave_the_others_alone_async(serve):
    limits = {"max_connections": 4, "max_connections_per_host": 2}
    with running(serve) as srv, running(serve) as other:
        async with AsyncClient(config=small(limits)) as c, contextlib.AsyncExitStack() as streams:
            for _ in range(2):
                r = await streams.enter_async_context(c.stream("GET", srv.url() + "/events"))
                await anext(r.iter_bytes())
            waiting = [asyncio.create_task(c.get(srv.url() + "/")) for _ in range(6)]
            async with asyncio.timeout(5):
                while queued(c) < 6:
                    await asyncio.sleep(0.01)
            assert shortages(c, srv.url()) == [STREAMS, STREAMS]
            assert shortages(c, other.url()) == [OPENS, OPENS]
            await streams.aclose()
            assert [r.text for r in await asyncio.gather(*waiting)] == ["small"] * 6


def test_an_idle_connection_to_another_host_gives_way_sync(serve):
    """Both pools are full, but one can close an idle connection. The other one can't."""
    with (
        running(serve) as srv,
        running(serve) as other,
        SyncClient(config=small({"max_connections": 2, "max_connections_per_host": 2})) as c,
    ):
        c.get(srv.url() + "/")
        assert connections(c) == [1, 0]
        first, _ = c._pool._groups[None].pools
        assert first.tight
        c.get(other.url() + "/")
        assert connections(c) == [1, 1]
        with c.stream("GET", other.url() + "/events") as r:
            next(r.iter_bytes())
            assert shortages(c, "http://elsewhere") == [EVICTS, STREAMS]
            assert c.get(srv.url(host="localhost") + "/").text == "small"  # another origin
            assert connections(c) == [1, 1]
            assert shortages(c, srv.url()) == [EVICTS, STREAMS]  # closed


async def test_an_idle_connection_to_another_host_gives_way_async(serve):
    config = small({"max_connections": 2, "max_connections_per_host": 2})
    with running(serve) as srv, running(serve) as other:
        async with AsyncClient(config=config) as c:
            await c.get(srv.url() + "/")
            first, _ = c._pool._groups[None].pools
            assert first.tight
            await c.get(other.url() + "/")
            assert connections(c) == [1, 1]
            async with c.stream("GET", other.url() + "/events") as r:
                await anext(r.iter_bytes())
                assert shortages(c, "http://elsewhere") == [EVICTS, STREAMS]
                assert (await c.get(srv.url(host="localhost") + "/")).text == "small"
                assert connections(c) == [1, 1]
                assert shortages(c, srv.url()) == [EVICTS, STREAMS]


def test_only_the_origin_at_its_limit_is_full_sync(serve):
    with running(serve) as srv, SyncClient(config=small({"max_connections_per_host": 2})) as c:
        with c.stream("GET", srv.url() + "/events") as r:
            next(r.iter_bytes())
            pool = c._pool._groups[None].pools[0]
            url = c._merge_url(srv.url())
            assert pool.shortage(url.scheme, url.host, url.effective_port) == STREAMS
            assert pool.shortage(url.scheme, url.host, 1) == OPENS


async def test_only_the_origin_at_its_limit_is_full_async(serve):
    with running(serve) as srv:
        async with AsyncClient(config=small({"max_connections_per_host": 2})) as c:
            async with c.stream("GET", srv.url() + "/events") as r:
                await anext(r.iter_bytes())
                assert shortages(c, srv.url())[0] == STREAMS
                assert c._pool._groups[None].pools[0].shortage("http", "127.0.0.1", 1) == OPENS


# ------------------------------------------------------------------ idle connections count for all threads together
HOSTS = 10


def for_hosts(version: HTTPVersion, max_connections: int) -> ClientConfig:
    """Every name is this machine: macOS has no 127.0.0.2."""
    limits = Limits(max_connections=max_connections)
    return replace(config(version), limits=limits, resolver=lambda host, port: ["127.0.0.1"])


def host_urls(srv: Any) -> list[str]:
    return host_names(srv, HOSTS)


def host_names(srv: Any, count: int) -> list[str]:
    return [srv.url().replace("127.0.0.1", f"host{n}.test") for n in range(count)]


@pytest.mark.parametrize("version", VERSIONS, ids=IDS)
def test_hosts_in_turn_keep_their_connections_sync(serve, version):
    """One thread's share is too small for them, but not all of it."""
    with running(serve) as srv, SyncClient(config=for_hosts(version, 12)) as c:
        for _ in range(3):
            for url in host_urls(srv):
                assert c.get(url).text == "small"
            assert sorted(connections(c)) == [1, 3, 3, 3]
        assert srv.server.connection_count == HOSTS


@pytest.mark.parametrize("version", VERSIONS, ids=IDS)
async def test_hosts_in_turn_keep_their_connections_async(serve, version):
    with running(serve) as srv:
        async with AsyncClient(config=for_hosts(version, 12)) as c:
            for _ in range(3):
                for url in host_urls(srv):
                    assert (await c.get(url)).text == "small"
                assert sorted(connections(c)) == [1, 3, 3, 3]
            assert srv.server.connection_count == HOSTS


def test_more_hosts_than_connections_take_turns(serve):
    with running(serve) as srv, SyncClient(config=for_hosts(HTTPVersion.HTTP_1_1, 4)) as c:
        for n, url in enumerate(host_urls(srv), 1):
            assert c.get(url).text == "small"
            assert connections(c) == [int(n > i) for i in range(4)]


def chosen(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Which thread each request goes to from now on. (One that looks up its host first chooses twice.)"""
    picks: list[int] = []
    pick = PoolGroup.pick

    def spy(self: PoolGroup, url: Any, stream: bool = False, alone: bool = False) -> Any:
        pool = pick(self, url, stream, alone)
        picks.append(self.pools.index(pool))
        return pool

    monkeypatch.setattr(PoolGroup, "pick", spy)
    return picks


def test_a_connection_wins_over_room_sync(serve):
    """The first thread has room again once a server is gone, but another one has a connection to this server."""
    with running(serve) as srv, SyncClient(config=local({"max_connections": 4})) as c:
        with running(serve) as gone:
            for url in [gone.url(), *host_names(srv, 3)]:
                c.get(url)
            assert connections(c) == [2, 2]
        wait_for(lambda: connections(c) == [1, 2])
        for url in host_names(srv, 3):
            assert c.get(url).text == "small"
        assert connections(c) == [1, 2]


async def test_a_connection_wins_over_room_async(serve):
    with running(serve) as srv:
        async with AsyncClient(config=local({"max_connections": 4})) as c:
            with running(serve) as gone:
                for url in [gone.url(), *host_names(srv, 3)]:
                    await c.get(url)
                assert connections(c) == [2, 2]
            async with asyncio.timeout(5):
                while connections(c) != [1, 2]:
                    await asyncio.sleep(0.01)
            for url in host_names(srv, 3):
                assert (await c.get(url)).text == "small"
            assert connections(c) == [1, 2]


def test_streams_spread_although_idle_connections_give_way_sync(serve, monkeypatch):
    """One thread has room, the other one has to close idle connections. Load counts all the same."""
    together = threading.Barrier(4)

    def first() -> bytes:
        together.wait()
        with c.stream("GET", srv.url() + "/slow") as r:
            return next(r.iter_bytes())

    with (
        running(serve) as srv,
        SyncClient(config=local({"max_connections": 12})) as c,
        ThreadPoolExecutor(4) as threads,
    ):
        for url in host_names(srv, 7):
            c.get(url)
        assert connections(c) == [6, 1]
        picks = chosen(monkeypatch)
        assert [f.result() for f in [threads.submit(first) for _ in range(4)]] == [b"slow"] * 4
        assert sorted(picks[-4:]) in ([0, 0, 1, 1], [0, 1, 1, 1])  # depends on how far the first one is


async def test_streams_spread_although_idle_connections_give_way_async(serve, monkeypatch):
    async def first() -> bytes:
        async with c.stream("GET", srv.url() + "/slow") as r:
            return await anext(r.iter_bytes())

    with running(serve) as srv:
        async with AsyncClient(config=local({"max_connections": 12})) as c:
            for url in host_names(srv, 7):
                await c.get(url)
            assert connections(c) == [6, 1]
            picks = chosen(monkeypatch)
            assert await asyncio.gather(*(first() for _ in range(4))) == [b"slow"] * 4
            assert sorted(picks[-4:]) in ([0, 0, 1, 1], [0, 1, 1, 1])


class FakePool:
    def __init__(self, shortage: _Shortage, load: int = 0, tight: bool = True) -> None:
        self.load, self.tight, self._shortage = load, tight, shortage

    def shortage(self, scheme: str, host: str, port: int, alone: bool) -> int:
        return self._shortage


class FullShards:
    """What the native part says once a pool has reached a limit."""

    def pick(self, spill: int, limited: bool) -> int:
        return -1


@pytest.mark.parametrize(
    ("pools", "stream", "expected"),
    [
        ([(NONE, 7), (NONE, 0)], False, 0),  # light use stays on the first thread
        ([(OPENS, 7), (OPENS, 0)], False, 0),
        ([(OPENS, 7), (NONE, 7)], False, 1),
        ([(NONE, 8), (NONE, 0)], False, 1),
        ([(EVICTS, 0), (NONE, 15)], False, 1),
        ([(EVICTS, 0), (NONE, 17)], False, 0),  # much busier
        ([(OPENS, 1), (EVICTS, 0)], True, 0),
        ([(OPENS, 2), (EVICTS, 0)], True, 1),
        ([(WAITS, 0), (EVICTS, 99)], False, 1),  # but a request never waits for a connection because of the load
        ([(STREAMS, 0), (WAITS, 99)], True, 1),
        ([(WAITS, 3), (WAITS, 2)], False, 1),
    ],
)
def test_the_choice(pools, stream, expected):
    group = object.__new__(PoolGroup)
    group.limited = True
    group._shards = FullShards()  # type: ignore[assignment]
    group.pools = [FakePool(*pool) for pool in pools]  # type: ignore[misc]
    assert group.pick(URL.parse("http://a/"), stream) is group.pools[expected]


def test_the_native_choice(serve):
    """Only the load counts without limits and below them. At a limit it says so, and Python looks closer."""
    with pytest.raises(ValueError, match="no pools"):
        _core.PoolShards([])
    with running(serve) as srv, SyncClient(config=local({"max_connections": 2})) as c:
        c.get(srv.url())
        group = c._pool._groups[None]
        assert loads(c) == [0, 0]
        assert group.pools[0].tight  # one connection each, and the first has it
        assert group._shards.pick(8, True) == -1
        assert group._shards.pick(8, False) == 0
        assert group._shards.pick(0, False) == 0  # as busy as the other one: the first of them


async def test_the_native_choice_under_load(serve):
    """The first thread until it is busy, then the least busy one."""
    with running(serve) as srv:
        async with AsyncClient(config=config()) as c, asyncio.timeout(8):
            tasks = [asyncio.create_task(c.get(srv.url() + "/slow")) for _ in range(PoolGroup.SPILL + 1)]
            while sum(loads(c)) < len(tasks):
                await asyncio.sleep(0)
            assert loads(c) == [PoolGroup.SPILL, 1] + [0] * (THREADS - 2)
            shards = c._pool._groups[None]._shards
            free = 2 if THREADS > 2 else 1
            for limited in (True, False):  # far below the limit
                assert shards.pick(PoolGroup.SPILL, limited) == free
                assert shards.pick(1, limited) == free
                assert shards.pick(PoolGroup.SPILL + 1, limited) == 0
            await asyncio.gather(*tasks)
