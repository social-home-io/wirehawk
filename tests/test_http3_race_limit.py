"""The background HTTP/3 connection stays within the connection limits, and requests don't wait for it."""

from __future__ import annotations

import asyncio
import contextlib
import socket
import threading
import time
from collections.abc import Iterator
from dataclasses import replace
from typing import Any

import pytest
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, Limits, SyncClient, Timeout
from wirehawk.web import Application, AsyncRequest, AsyncStreamResponse, Response

LIMITS = ["max_connections", "max_connections_per_host"]


def config(pki: Any, **limits: int) -> ClientConfig:
    """Whoever waits for the silent HTTP/3 port waits for 20 seconds."""
    return ClientConfig(
        trust_env=False,
        tls=pki.client_tls(),
        http2=False,
        http3=True,
        limits=Limits(pool_shards=1, **limits),
        timeout=Timeout(connect=20, pool=20),
    )


def make_app(alt_svc: str | None = None) -> tuple[Application, threading.Event]:
    app, end = Application(), threading.Event()

    @app.get("/")
    async def index(request: AsyncRequest) -> Response:
        return Response(text="ok", headers={"Alt-Svc": alt_svc} if alt_svc else {})

    @app.get("/stream")
    async def stream(request: AsyncRequest) -> AsyncStreamResponse:
        response = AsyncStreamResponse()
        await response.prepare(request)
        await response.write(b"first")
        while not end.is_set():
            await asyncio.sleep(0.02)
        return response

    return app, end


@contextlib.contextmanager
def silent_http3(serve: Any, pki: Any) -> Iterator[tuple[str, threading.Event]]:
    """A server that advertises HTTP/3 on a port where nobody answers."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1", 0))
        app, end = make_app(f'h3=":{udp.getsockname()[1]}"; ma=60')
        with serve(app, tls=pki.server_tls()) as srv:
            try:
                yield srv.url(host="localhost"), end
            finally:
                end.set()


def pool_of(c: AsyncClient | SyncClient) -> Any:
    ((pool,),) = (group.pools for group in c._pool._groups.values())
    return pool


@pytest.mark.parametrize("limit", LIMITS)
def test_no_race_without_room_sync(serve, pki, limit):
    with silent_http3(serve, pki) as (url, _), SyncClient(config=config(pki, **{limit: 1})) as c:
        for _ in range(3):
            assert c.get(url + "/").http_version == "HTTP/1.1"
            assert pool_of(c).connection_count == 1


@pytest.mark.parametrize("limit", LIMITS)
async def test_no_race_without_room_async(serve, pki, limit):
    with silent_http3(serve, pki) as (url, _):
        async with AsyncClient(config=config(pki, **{limit: 1})) as c:
            for _ in range(3):
                assert (await c.get(url + "/")).http_version == "HTTP/1.1"
                assert pool_of(c).connection_count == 1


@pytest.mark.parametrize("limit", LIMITS)
def test_a_request_takes_the_slot_of_a_race_sync(serve, pki, limit):
    with silent_http3(serve, pki) as (url, end), SyncClient(config=config(pki, **{limit: 2})) as c:
        c.get(url + "/")
        with c.stream("GET", url + "/stream") as held:
            chunks = held.iter_bytes()
            assert next(iter(chunks)) == b"first"
            assert pool_of(c).connection_count == 2  # the race is on
            started = time.monotonic()
            assert c.get(url + "/").http_version == "HTTP/1.1"
            assert time.monotonic() - started < 10
            assert pool_of(c).connection_count == 2
            end.set()


@pytest.mark.parametrize("limit", LIMITS)
async def test_a_request_takes_the_slot_of_a_race_async(serve, pki, limit):
    with silent_http3(serve, pki) as (url, end):
        async with AsyncClient(config=config(pki, **{limit: 2})) as c:
            await c.get(url + "/")
            async with c.stream("GET", url + "/stream") as held:
                assert await anext(aiter(held.iter_bytes())) == b"first"
                assert pool_of(c).connection_count == 2
                async with asyncio.timeout(10):
                    assert (await c.get(url + "/")).http_version == "HTTP/1.1"
                assert pool_of(c).connection_count == 2
                end.set()


def test_a_request_to_another_server_takes_the_slot_of_a_race_sync(serve, pki):
    app, _ = make_app()
    with silent_http3(serve, pki) as (url, end), serve(app) as other:
        with SyncClient(config=config(pki, max_connections=2)) as c:
            c.get(url + "/")
            with c.stream("GET", url + "/stream"):
                assert pool_of(c).connection_count == 2
                started = time.monotonic()
                assert c.get(other.url() + "/").text == "ok"
                assert time.monotonic() - started < 10
                assert pool_of(c).connection_count == 2
                end.set()


async def test_a_request_to_another_server_takes_the_slot_of_a_race_async(serve, pki):
    app, _ = make_app()
    with silent_http3(serve, pki) as (url, end), serve(app) as other:
        async with AsyncClient(config=config(pki, max_connections=2)) as c:
            await c.get(url + "/")
            async with c.stream("GET", url + "/stream"):
                assert pool_of(c).connection_count == 2
                async with asyncio.timeout(10):
                    assert (await c.get(other.url() + "/")).text == "ok"
                assert pool_of(c).connection_count == 2
                end.set()


def test_a_race_that_gave_way_leaves_nothing_behind(serve, pki):
    """Its server is forgotten once its TCP connection is gone too, and its dial ends."""
    app, other_end = make_app()
    with silent_http3(serve, pki) as (url, end), serve(app) as other:
        with SyncClient(config=config(pki, max_connections=2)) as c:
            c.get(url + "/")
            with c.stream("GET", url + "/stream"):
                pass  # not read: closes the connection
            pool, deadline = pool_of(c), time.monotonic() + 10
            while pool.connection_count != 1:  # only the race
                assert time.monotonic() < deadline
                time.sleep(0.01)
            with c.stream("GET", other.url() + "/stream"), c.stream("GET", other.url() + "/stream"):
                assert (pool.connection_count, pool.origins) == (2, 1)
            end.set()
            other_end.set()


@pytest.mark.parametrize("limit", LIMITS)
def test_an_idle_connection_makes_room_for_the_race_sync(serve, pki, limit):
    app, end = make_app()
    cfg = config(pki, **{limit: 2})
    with serve(app, tls=pki.server_tls(), http3=True) as srv, SyncClient(config=cfg) as c:
        url = srv.url(host="localhost")
        streams = [c.stream("GET", url + "/stream", http_version=HTTPVersion.HTTP_1_1) for _ in range(2)]
        with streams[0] as one, streams[1] as two:
            end.set()
            assert one.read() == two.read() == b"first"
        assert pool_of(c).connection_count == 2
        deadline = time.monotonic() + 10
        while c.get(url + "/").http_version != "HTTP/3":
            assert pool_of(c).connection_count <= 2
            assert time.monotonic() < deadline
            time.sleep(0.02)


@pytest.mark.parametrize("limit", LIMITS)
async def test_an_idle_connection_makes_room_for_the_race_async(serve, pki, limit):
    app, end = make_app()
    cfg = config(pki, **{limit: 2})
    with serve(app, tls=pki.server_tls(), http3=True) as srv:
        async with AsyncClient(config=cfg) as c, asyncio.timeout(10):
            url = srv.url(host="localhost")
            streams = [c.stream("GET", url + "/stream", http_version=HTTPVersion.HTTP_1_1) for _ in range(2)]
            async with streams[0] as one, streams[1] as two:
                end.set()
                assert await one.read() == await two.read() == b"first"
            assert pool_of(c).connection_count == 2
            while (await c.get(url + "/")).http_version != "HTTP/3":
                assert pool_of(c).connection_count <= 2
                await asyncio.sleep(0.02)


def test_http3_at_a_limit_of_one_once_the_idle_connection_expired(serve, pki):
    """As docs/client.md says."""
    app, _ = make_app()
    cfg = config(pki)
    cfg = replace(cfg, limits=Limits(max_connections=1, keepalive_expiry=0.3))
    with serve(app, tls=pki.server_tls(), http3=True) as srv, SyncClient(config=cfg) as c:
        url = srv.url(host="localhost") + "/"
        assert [c.get(url).http_version for _ in range(3)] == ["HTTP/1.1"] * 3
        deadline = time.monotonic() + 10
        while pool_of(c).connection_count:
            assert time.monotonic() < deadline
            time.sleep(0.05)
        assert c.get(url).http_version == "HTTP/3"
