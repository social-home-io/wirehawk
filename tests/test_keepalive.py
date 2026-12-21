"""SyncClient keep-alive: pooled reuse by default, ``Limits(keepalive=False)`` for one request per connection.

``Limits(keepalive=False)`` is aiohttp's ``TCPConnector(force_close=True)``.
``Limits(keepalive_expiry=0)`` is something else: it keeps idle connections
until the server closes them.
"""

from __future__ import annotations

import asyncio
import time

import pytest
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, Limits, SyncClient
from wirehawk.web import Application, AsyncRequest, Response

VERSIONS = [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2]  # HTTP/2: h2c prior knowledge
IDS = ["h1", "h2"]


def make_app() -> Application:
    app = Application()

    @app.get("/peer")
    async def peer(request: AsyncRequest) -> Response:
        # The client's source port names the connection the request came on.
        return Response(text=f"{request.remote_address.port} {request.headers.get('connection', '-')}")

    return app


def config(version: HTTPVersion, **limits: object) -> ClientConfig:
    return ClientConfig(trust_env=False, http_version=version, limits=Limits(**limits))  # type: ignore[arg-type]


def _open_connections(c: SyncClient | AsyncClient) -> int:
    return sum(p.connection_count for group in c._pools.values() for p in group.pools)


def _ports(texts: list[str]) -> list[str]:
    return [t.split()[0] for t in texts]


def _wait_closed(c: SyncClient | AsyncClient) -> None:
    deadline = time.monotonic() + 5
    while _open_connections(c) and time.monotonic() < deadline:
        time.sleep(0.01)
    assert _open_connections(c) == 0


# -------------------------------------------------------------- the default
@pytest.mark.parametrize("version", VERSIONS, ids=IDS)
def test_default_reuses_the_connection(serve, version):
    with serve(make_app()) as srv, SyncClient(config=config(version)) as c:
        texts = [c.get(srv.url() + "/peer").text for _ in range(3)]
        assert len(set(_ports(texts))) == 1
        assert _open_connections(c) == 1


@pytest.mark.parametrize("version", VERSIONS, ids=IDS)
def test_keepalive_expiry_zero_keeps_idle_connections(serve, version):
    # 0 disables idle expiry; it does not turn keep-alive off.
    with serve(make_app()) as srv, SyncClient(config=config(version, keepalive_expiry=0)) as c:
        texts = [c.get(srv.url() + "/peer").text for _ in range(3)]
        assert len(set(_ports(texts))) == 1
        time.sleep(0.6)  # past the pool reaper's shortest period
        assert _open_connections(c) == 1


# ----------------------------------------------------------- keepalive=False
def test_no_keepalive_sends_connection_close_http1_sync(serve):
    with serve(make_app()) as srv, SyncClient(config=config(HTTPVersion.HTTP_1_1, keepalive=False)) as c:
        texts = [c.get(srv.url() + "/peer").text for _ in range(3)]
        assert [t.split()[1] for t in texts] == ["close"] * 3
        assert len(set(_ports(texts))) == 3
        _wait_closed(c)


async def test_no_keepalive_sends_connection_close_http1_async(serve):
    async with AsyncClient(config=config(HTTPVersion.HTTP_1_1, keepalive=False)) as c:
        with serve(make_app()) as srv:
            texts = [(await c.get(srv.url() + "/peer")).text for _ in range(3)]
            assert [t.split()[1] for t in texts] == ["close"] * 3
            assert len(set(_ports(texts))) == 3
            await asyncio.to_thread(_wait_closed, c)


def test_no_keepalive_http2_sync(serve):
    with serve(make_app()) as srv, SyncClient(config=config(HTTPVersion.HTTP_2, keepalive=False)) as c:
        texts = [c.get(srv.url() + "/peer").text for _ in range(3)]
        assert len(set(_ports(texts))) == 3
        _wait_closed(c)


async def test_no_keepalive_http2_async(serve):
    async with AsyncClient(config=config(HTTPVersion.HTTP_2, keepalive=False)) as c:
        with serve(make_app()) as srv:
            texts = [(await c.get(srv.url() + "/peer")).text for _ in range(3)]
            assert len(set(_ports(texts))) == 3
            # Concurrent requests are not multiplexed onto one connection either.
            together = await asyncio.gather(*(c.get(srv.url() + "/peer") for _ in range(4)))
            assert len(set(_ports([r.text for r in together]))) == 4
            await asyncio.to_thread(_wait_closed, c)


@pytest.mark.parametrize("version", VERSIONS, ids=IDS)
def test_no_keepalive_streamed_response_closes_after_body(serve, version):
    with serve(make_app()) as srv, SyncClient(config=config(version, keepalive=False)) as c:
        with c.stream("GET", srv.url() + "/peer") as r:
            first = r.read().decode()
        second = c.get(srv.url() + "/peer").text
        assert _ports([first]) != _ports([second])
        _wait_closed(c)
