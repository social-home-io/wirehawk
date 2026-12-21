"""SyncClient keep-alive: pooled reuse by default, ``Limits(keepalive=False)`` for one request per connection.

``Limits(keepalive=False)`` is aiohttp's ``TCPConnector(force_close=True)``.
``Limits(keepalive_expiry=0)`` is something else: it keeps idle connections
until the server closes them.
"""

from __future__ import annotations

import asyncio
import gc
import threading
import time
from dataclasses import fields

import pytest
import wirehawk
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, Limits, SyncClient
from wirehawk.client._base import _Defaults
from wirehawk.client._pool import _TRANSPORT_FIELDS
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
    return sum(p.connection_count for group in c._pool._groups.values() for p in group.pools)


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


@pytest.mark.parametrize("version", VERSIONS, ids=IDS)
async def test_shared_connection_pool(serve, version):
    pool = wirehawk.ConnectionPool(config(version, max_connections=1))
    with serve(make_app()) as srv:
        url = srv.url() + "/peer"
        async with AsyncClient(pool=pool, timeout=5, dns_cache_ttl=0) as asynchronous:
            with SyncClient(pool=pool, headers={"X-Test": "sync"}) as sync:
                first = await asyncio.to_thread(sync.get, url)
                assert "X-Test" not in asynchronous.headers
                assert sync.cookies is not asynchronous.cookies
                assert sync.config.dns_cache_ttl != asynchronous.config.dns_cache_ttl
                assert sync.config.limits == asynchronous.config.limits
            second = await asynchronous.get(url)
            assert first.text == second.text
            pool.close()
            assert asynchronous.is_closed
            with pytest.raises(RuntimeError, match="closed"):
                await asynchronous.get(url)
    pool.close()
    with pytest.raises(RuntimeError, match="closed"):
        SyncClient(pool=pool)


async def test_simple_helpers_share_connection(serve):
    with serve(make_app()) as srv:
        url = srv.url() + "/peer"
        try:
            first = await asyncio.to_thread(wirehawk.get, url)
            assert (await wirehawk.aget(url)).text == first.text
            await asyncio.to_thread(wirehawk.close)
            assert (await wirehawk.aget(url)).text == first.text
            assert (await asyncio.to_thread(wirehawk.get, url)).text == first.text
        finally:
            await wirehawk.aclose()
            await asyncio.to_thread(wirehawk.close)


def test_shared_pool_rejects_incompatible_options():
    pool = wirehawk.ConnectionPool(trust_env=False)
    for option in (
        {"verify": False},
        {"proxy": "http://localhost:1234"},
        {"trust_env": True},
        {"resolver": lambda *_: []},
        {"address_filter": lambda *_: True},
        {"limits": Limits(max_connections=2)},
    ):
        with pytest.raises(ValueError, match="pool"):
            SyncClient(pool=pool, **option)
    pool.close()


async def test_shared_pool_limit_and_cancellation(serve):
    app = make_app()
    started = asyncio.Event()
    loop = asyncio.get_running_loop()
    release = threading.Event()

    @app.get("/hold")
    async def hold(request: AsyncRequest) -> Response:
        loop.call_soon_threadsafe(started.set)
        while not release.is_set():
            await asyncio.sleep(0.01)
        return Response(text="done")

    pool = wirehawk.ConnectionPool(limits=Limits(max_connections=1), trust_env=False)
    with serve(app) as srv, SyncClient(pool=pool) as sync:
        async with AsyncClient(pool=pool) as client:
            holder = asyncio.create_task(asyncio.to_thread(sync.get, srv.url() + "/hold"))
            try:
                await asyncio.wait_for(started.wait(), 5)
                url = srv.url() + "/peer"
                with pytest.raises(wirehawk.PoolTimeout):
                    await client.get(url, timeout=wirehawk.Timeout(pool=0.1))
                waiting = asyncio.create_task(client.get(url))
                await asyncio.sleep(0.01)
                waiting.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await waiting
            finally:
                release.set()
                assert (await holder).text == "done"
            assert (await client.get(url)).status_code == 200
    pool.close()


def test_pool_configuration_excludes_request_defaults():
    cfg = ClientConfig(headers={"Authorization": "example"}, base_url="https://example.org", trust_env=False)
    pool = wirehawk.ConnectionPool(cfg)
    with SyncClient(pool=pool) as client:
        assert client.base_url is None
        assert "authorization" not in client.headers
        assert not client.config.trust_env
    with pytest.raises(TypeError, match="pool options"):
        wirehawk.ConnectionPool(headers={"X-Test": "invalid"})
    pool.close()


async def test_shared_connection_keeps_request_state_private(serve):
    app = Application()

    @app.get("/")
    async def identity(request: AsyncRequest) -> Response:
        response = Response(text=f"{request.headers.get('authorization', '-')} {request.headers.get('cookie', '-')}")
        response.set_cookie("session", "sync")
        return response

    pool = wirehawk.ConnectionPool(trust_env=False)
    with serve(app) as srv, SyncClient(pool=pool, auth=("user", "test")) as sync:
        async with AsyncClient(pool=pool) as client:
            url = srv.url() + "/"
            assert (await asyncio.to_thread(sync.get, url)).text.startswith("Basic ")
            assert (await asyncio.to_thread(sync.get, url)).text.endswith("session=sync")
            assert (await client.get(url)).text == "- -"
    pool.close()


def _native_pools(pool):
    # Retain the shards themselves: close clears the group's registry.
    shards = [p for group in pool._groups.values() for p in group.pools]
    assert any(p.connection_count for p in shards)
    return shards


async def _assert_drained(shards):
    async with asyncio.timeout(5):
        while any(p.connection_count for p in shards):
            await asyncio.sleep(0.01)


@pytest.mark.parametrize("finalize", [False, True], ids=["close", "gc"])
async def test_native_shutdown(serve, finalize):
    with serve(make_app()) as srv:
        pool = wirehawk.ConnectionPool(trust_env=False)
        async with AsyncClient(pool=pool) as client:
            await client.get(srv.url() + "/peer")
        del client
        shards = _native_pools(pool)
        if finalize:
            del pool
            gc.collect()
        else:
            pool.close()
        await _assert_drained(shards)


@pytest.mark.parametrize("sync_first", [False, True])
async def test_helper_shutdown(serve, sync_first):
    with serve(make_app()) as srv:
        url = srv.url() + "/peer"
        try:
            await asyncio.to_thread(wirehawk.get, url)
            await wirehawk.aget(url)
            pool = _Defaults.pool
            shards = _native_pools(pool)
            if sync_first:
                await asyncio.to_thread(wirehawk.close)
            else:
                await wirehawk.aclose()
            assert any(p.connection_count for p in shards)
            if sync_first:
                await wirehawk.aclose()
            else:
                await asyncio.to_thread(wirehawk.close)
            await _assert_drained(shards)
        finally:
            await wirehawk.aclose()
            await asyncio.to_thread(wirehawk.close)


async def test_close_in_flight(serve):
    app = make_app()
    arrived = asyncio.Semaphore(0)
    loop = asyncio.get_running_loop()
    release = threading.Event()

    @app.get("/hold")
    async def hold(request: AsyncRequest) -> Response:
        loop.call_soon_threadsafe(arrived.release)
        while not release.is_set():
            await asyncio.sleep(0.01)
        return Response(text="done")

    pool = wirehawk.ConnectionPool(trust_env=False)
    with serve(app) as srv, SyncClient(pool=pool) as sync:
        async with AsyncClient(pool=pool) as client:
            url = srv.url() + "/hold"
            requests = asyncio.gather(
                asyncio.to_thread(sync.get, url, timeout=10), client.get(url, timeout=10), return_exceptions=True
            )
            try:
                async with asyncio.timeout(5):
                    await arrived.acquire()
                    await arrived.acquire()
                pool.close()
                results = await asyncio.wait_for(requests, 5)
                assert all(isinstance(r, wirehawk.RequestCancelledError) for r in results), results
            finally:
                release.set()
                pool.close()


@pytest.mark.parametrize("borrower", [SyncClient, AsyncClient])
def test_unclosed_borrower(serve, borrower):
    pool = wirehawk.ConnectionPool(trust_env=False)
    with serve(make_app()) as srv, SyncClient(pool=pool) as other:
        url = srv.url() + "/peer"
        before = other.get(url).text
        client = borrower(pool=pool)
        with pytest.warns(ResourceWarning, match=f"unclosed {borrower.__name__}"):
            del client
            gc.collect()
        assert not pool.is_closed
        assert other.get(url).text == before
    pool.close()


def test_client_config_classification():
    per_client = {
        "base_url",
        "headers",
        "timeout",
        "redirects",
        "retries",
        "decompress",
        "cookie_jar",
        "user_agent",
        "websocket",
        "json",
        "dns_cache_ttl",
    }
    assert _TRANSPORT_FIELDS.isdisjoint(per_client)
    assert _TRANSPORT_FIELDS | per_client == {f.name for f in fields(ClientConfig)}


@pytest.mark.parametrize("key", ["address_filter", "resolver"])
async def test_equal_bound_methods(key):
    class Guard:
        def check(self, *args):
            return True

    guard = Guard()
    pool = wirehawk.ConnectionPool(**{key: guard.check})
    try:
        with SyncClient(pool=pool, **{key: guard.check}):
            async with AsyncClient(pool=pool, **{key: guard.check}):
                pass
    finally:
        pool.close()


def test_helper_finalizer_does_not_wait_for_lock():
    wirehawk.close()
    asyncio.run(wirehawk.aclose())
    survivor = SyncClient._for_helpers()
    clients = [AsyncClient._for_helpers()]

    def collect():
        clients.clear()
        gc.collect()

    worker = threading.Thread(target=collect)
    try:
        with pytest.warns(ResourceWarning, match="unclosed AsyncClient"):
            with _Defaults.lock:
                worker.start()
                worker.join(2)
                assert not worker.is_alive()
    finally:
        worker.join(5)
        survivor.close()
    assert survivor._pool.is_closed


def test_pool_warning():
    pool = wirehawk.ConnectionPool()
    with pytest.warns(ResourceWarning, match="unclosed ConnectionPool"):
        del pool
        gc.collect()
