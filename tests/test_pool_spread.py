"""Which I/O thread serves a request: large bodies spread out, light use shares one, a full one is avoided."""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from typing import Any

import pytest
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
        wait_for(lambda: not any(p.crowded for p in c._pool._groups[None].pools))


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
                while any(p.crowded for p in c._pool._groups[None].pools):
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


async def test_a_multiplexed_connection_with_room_is_not_full(serve):
    with running(serve) as srv:
        async with AsyncClient(config=small({"max_connections_per_host": 2}, HTTPVersion.HTTP_2)) as c:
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
            assert pool.crowded and pool.full("http", "elsewhere", 80)
            assert c.get(srv.url() + "/").text == "small"
            assert connections(c) == [1, 1]


def test_only_the_origin_at_its_limit_is_full(serve):
    with running(serve) as srv, SyncClient(config=small({"max_connections_per_host": 2})) as c:
        with c.stream("GET", srv.url() + "/events") as r:
            next(r.iter_bytes())
            pool = c._pool._groups[None].pools[0]
            url = c._merge_url(srv.url())
            assert pool.crowded
            assert pool.full(url.scheme, url.host, url.effective_port)
            assert not pool.full(url.scheme, url.host, 1)
