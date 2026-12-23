"""Which I/O thread serves a request: large bodies spread out, light use shares one."""

from __future__ import annotations

import asyncio
import time

import pytest
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, SyncClient
from wirehawk.web import Application, AsyncRequest, AsyncStreamResponse, Response

THREADS = 4
MIB = 1024 * 1024
VERSIONS = [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2]
IDS = ["h1", "h2"]


def make_app() -> Application:
    app = Application()

    @app.get("/")
    async def small(request: AsyncRequest) -> Response:
        return Response(text="small")

    @app.get("/big")
    async def big(request: AsyncRequest) -> Response:
        return Response(body=b"x" * (8 * MIB))

    @app.get("/events")
    async def events(request: AsyncRequest) -> AsyncStreamResponse:
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        await resp.write(b"first")
        await asyncio.sleep(1)
        return resp

    return app


def config(version: HTTPVersion = HTTPVersion.HTTP_1_1) -> ClientConfig:
    return ClientConfig(trust_env=False, io_threads=THREADS, http_version=version)


def connections(client: AsyncClient | SyncClient) -> list[int]:
    (group,) = client._pool._groups.values()
    return [p.connection_count for p in group.pools]


def loads(client: AsyncClient | SyncClient) -> list[int]:
    (group,) = client._pool._groups.values()
    return [p.load for p in group.pools]


def wait_until_idle(client: AsyncClient | SyncClient) -> None:
    end = time.monotonic() + 5
    while any(loads(client)):
        assert time.monotonic() < end, loads(client)
        time.sleep(0.01)


@pytest.mark.parametrize("version", VERSIONS, ids=IDS)
def test_large_bodies_spread_sync(serve, version):
    with serve(make_app()) as srv, SyncClient(config=config(version)) as c:
        streams = []
        for _ in range(THREADS):
            context = c.stream("GET", srv.url() + "/big")
            body = context.__enter__().iter_bytes()
            got = 0
            while got < MIB:
                got += len(next(body))
            streams.append((context, body, got))
        assert connections(c) == [1] * THREADS
        for context, body, got in streams:
            assert got + sum(map(len, body)) == 8 * MIB
            context.__exit__(None, None, None)
        wait_until_idle(c)
        assert c.get(srv.url() + "/").text == "small"
        assert connections(c) == [1] * THREADS


@pytest.mark.parametrize("version", VERSIONS, ids=IDS)
async def test_large_bodies_spread_async(serve, version):
    with serve(make_app()) as srv:
        async with AsyncClient(config=config(version)) as c:
            streams = []
            for _ in range(THREADS):
                context = c.stream("GET", srv.url() + "/big")
                body = (await context.__aenter__()).iter_bytes()
                got = 0
                while got < MIB:
                    got += len(await anext(body))
                streams.append((context, body, got))
            assert connections(c) == [1] * THREADS
            for context, body, got in streams:
                rest = [len(chunk) async for chunk in body]
                assert got + sum(rest) == 8 * MIB
                await context.__aexit__(None, None, None)
            wait_until_idle(c)
            assert (await c.get(srv.url() + "/")).text == "small"
            assert connections(c) == [1] * THREADS


def test_a_body_left_early_no_longer_counts(serve):
    with serve(make_app()) as srv, SyncClient(config=config()) as c:
        for _ in range(3):
            with c.stream("GET", srv.url() + "/big") as r:
                next(r.iter_bytes())
            wait_until_idle(c)
        assert connections(c)[1:] == [0] * (THREADS - 1)


def test_light_use_stays_on_one_thread(serve):
    """Quiet event streams and small answers don't open connections on other threads."""
    with serve(make_app()) as srv, SyncClient(config=config()) as c:
        with c.stream("GET", srv.url() + "/events") as r:
            assert next(r.iter_bytes()) == b"first"
            for _ in range(20):
                c.get(srv.url() + "/")
            assert connections(c) == [2] + [0] * (THREADS - 1)
