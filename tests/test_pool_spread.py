"""Which I/O thread serves a request: large bodies spread out, light use shares one, a full one is avoided."""

from __future__ import annotations

import asyncio
import contextlib
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from typing import Any

import pytest
from wirehawk import ConnectError, PoolTimeout, TimeoutException
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, Limits, SyncClient, Timeout
from wirehawk.client._pool import PoolGroup
from wirehawk.web import Application, AsyncRequest, AsyncStreamResponse, Response

THREADS = 4
MIB = 1024 * 1024
VERSIONS = [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2]
IDS = ["h1", "h2"]


@contextmanager
def running(serve: Any) -> Iterator[Any]:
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

    with serve(app) as srv:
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


def small(limits: dict[str, int], version: HTTPVersion = HTTPVersion.HTTP_1_1) -> ClientConfig:
    return ClientConfig(
        trust_env=False, io_threads=2, http_version=version, limits=Limits(**limits), timeout=Timeout(pool=1)
    )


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
        wait_for(lambda: nothing_held(c))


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
                while not nothing_held(c):
                    await asyncio.sleep(0.01)


@SMALL
async def test_every_thread_is_full(serve, limits):
    """The request waits where a request ends, not behind event streams."""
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
                    while not all(p.crowded for p in c._pool._groups[None].pools):
                        await asyncio.sleep(0.01)
                assert (await c.get(srv.url() + "/")).text == "small"
                assert (await slow).text == "slow"
            assert connections(c)[1] == 1


def nothing_held(c: AsyncClient | SyncClient) -> bool:
    return not any(p.crowded for p in c._pool._groups[None].pools)


def stuck_on_streams(c: AsyncClient | SyncClient, url: str) -> bool:
    parsed = c._merge_url(url)
    pools = c._pool._groups[None].pools
    return all(p.shortage(parsed.scheme, parsed.host, parsed.effective_port) == 2 for p in pools)


@SMALL
def test_every_thread_has_streams_only_sync(serve, limits):
    """The requests that wait are spread: whichever stream ends first, some of them go on."""
    with running(serve) as srv, SyncClient(config=small(limits)) as c, ThreadPoolExecutor(6) as threads:
        with contextlib.ExitStack() as streams:
            for _ in range(3):
                next(streams.enter_context(c.stream("GET", srv.url() + "/events")).iter_bytes())
            assert stuck_on_streams(c, srv.url())
            waiting = [threads.submit(c.get, srv.url() + "/") for _ in range(6)]
            wait_for(lambda: sum(loads(c)) == 6)
            assert loads(c) == [3, 3]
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
                    while sum(loads(c)) < 6:
                        await asyncio.sleep(0.01)
                assert loads(c) == [3, 3]
            assert [r.text for r in await asyncio.gather(*waiting)] == ["small"] * 6


# Two connections on two threads.
PAIR = pytest.mark.parametrize("limits", [{"max_connections_per_host": 2}, {"max_connections": 2}], ids=["host", "all"])


@PAIR
def test_requests_that_start_with_a_stream_sync(serve, limits):
    """The stream's connection isn't open yet, but the thread is taken at once."""
    with running(serve) as srv, SyncClient(config=small(limits)) as c, ThreadPoolExecutor(3) as threads:
        for _ in range(5):
            go = threading.Barrier(4)

            def get(go: threading.Barrier = go) -> str:
                go.wait()
                return c.get(srv.url() + "/").text

            waiting = [threads.submit(get) for _ in range(3)]
            go.wait()
            with c.stream("GET", srv.url() + "/events") as r:
                next(r.iter_bytes())
                assert [w.result() for w in waiting] == ["small"] * 3
            wait_for(lambda: nothing_held(c))


@PAIR
async def test_requests_that_start_with_a_stream_async(serve, limits):
    with running(serve) as srv:
        async with AsyncClient(config=small(limits)) as c:
            for _ in range(5):
                done = asyncio.Event()

                async def events(done: asyncio.Event = done) -> None:
                    async with c.stream("GET", srv.url() + "/events") as r:
                        await anext(r.iter_bytes())
                        await done.wait()

                stream = asyncio.create_task(events())
                try:
                    answers = await asyncio.gather(*(c.get(srv.url() + "/") for _ in range(3)))
                    assert [r.text for r in answers] == ["small"] * 3
                finally:
                    done.set()
                    await stream
                async with asyncio.timeout(5):
                    while not nothing_held(c):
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
        wait_for(lambda: nothing_held(c))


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
                while not nothing_held(c):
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


def test_an_idle_connection_to_another_host_gives_way(serve):
    """max_connections is reached, but the pool has room: it can close the idle connection."""
    with (
        running(serve) as srv,
        running(serve) as other,
        SyncClient(config=small({"max_connections": 2, "max_connections_per_host": 2})) as c,
    ):
        c.get(srv.url() + "/")
        assert connections(c) == [1, 0]
        pool = c._pool._groups[None].pools[0]
        assert not pool.crowded
        c.get(other.url() + "/")
        assert connections(c) == [1, 0]
        with c.stream("GET", other.url() + "/events") as r:
            next(r.iter_bytes())
            assert pool.crowded and pool.shortage("http", "elsewhere", 80) == 2
            assert c.get(srv.url() + "/").text == "small"
            assert connections(c) == [1, 1]


def test_only_the_origin_at_its_limit_is_full(serve):
    with running(serve) as srv, SyncClient(config=small({"max_connections_per_host": 2})) as c:
        with c.stream("GET", srv.url() + "/events") as r:
            next(r.iter_bytes())
            pool = c._pool._groups[None].pools[0]
            url = c._merge_url(srv.url())
            assert pool.crowded
            assert pool.shortage(url.scheme, url.host, url.effective_port) == 2
            assert pool.shortage(url.scheme, url.host, 1) == 0
