"""HTTP/3 (QUIC) end to end through the Python client and server."""

from __future__ import annotations

import asyncio
import contextlib
import errno
import os
import socket
import threading
import time
from dataclasses import replace

import pytest
from wirehawk import TimeoutException
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, Limits, SyncClient, Timeout
from wirehawk.client._pool import _Shortage
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncStreamResponse,
    HTTP3Config,
    Response,
    ServerTimeouts,
    json_response,
)


def make_app() -> Application:
    app = Application()

    @app.get("/")
    async def index(request: AsyncRequest) -> Response:
        return json_response({"version": request.http_version, "tls": request.tls.version if request.tls else None})

    @app.post("/echo")
    async def echo(request: AsyncRequest) -> Response:
        return Response(body=await request.read())

    @app.get("/sync")
    def sync(request) -> Response:
        return Response(text=f"sync over {request.http_version}")

    return app


async def test_forced_http3(serve, pki):
    cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=True, http_version=HTTPVersion.HTTP_3)
    with serve(make_app(), tls=pki.server_tls(), http3=True) as srv:
        base = srv.url(host="localhost")
        async with AsyncClient(config=cfg) as c:
            r = await c.get(base + "/")
            assert r.http_version == "HTTP/3"
            assert r.json() == {"version": "HTTP/3", "tls": "TLSv1.3"}
            payload = os.urandom(3 * 1024 * 1024)
            r = await c.post(base + "/echo", content=payload)
            assert r.content == payload
            assert (await c.get(base + "/sync")).text == "sync over HTTP/3"


def huge_timeouts(serve, pki):
    """A server and a client config whose QUIC timeouts are finite but don't fit a nanosecond count."""
    app = make_app()
    app.config = replace(
        app.config, http3=HTTP3Config(idle_timeout=1e300), timeouts=ServerTimeouts(tls_handshake=1e300)
    )
    cfg = ClientConfig(
        trust_env=False,
        tls=pki.client_tls(),
        http3=True,
        http_version=HTTPVersion.HTTP_3,
        limits=Limits(h3_idle_timeout=1e300),
    )
    return serve(app, tls=pki.server_tls(), http3=True), cfg


async def test_huge_quic_timeouts(serve, pki):
    server, cfg = huge_timeouts(serve, pki)
    with server as srv:
        async with AsyncClient(config=cfg) as c:
            for _ in range(2):  # the second request reuses the connection
                r = await c.post(srv.url(host="localhost") + "/echo", content=b"hi", timeout=5)
                assert (r.http_version, r.content) == ("HTTP/3", b"hi")


def test_huge_quic_timeouts_sync(serve, pki):
    server, cfg = huge_timeouts(serve, pki)
    with server as srv, SyncClient(config=cfg) as c:
        for _ in range(2):  # the second request reuses the connection
            r = c.get(srv.url(host="localhost") + "/sync", timeout=5)
            assert (r.http_version, r.text) == ("HTTP/3", "sync over HTTP/3")


def test_alt_svc_upgrade_to_http3(serve, pki):
    cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=True)
    with serve(make_app(), tls=pki.server_tls(), http3=True) as srv, SyncClient(config=cfg) as c:
        base = srv.url(host="localhost")
        first = c.get(base + "/")
        assert first.http_version in ("HTTP/2", "HTTP/1.1")
        assert "h3=" in first.headers.get("alt-svc", "")
        # The HTTP/3 connection is set up in the background: requests keep
        # using HTTP/2 until its handshake is done (slow runners need longer).
        deadline = time.monotonic() + 10
        versions: set[str] = set()
        while "HTTP/3" not in versions and time.monotonic() < deadline:
            versions.add(c.get(base + "/").http_version)
            time.sleep(0.05)
        assert "HTTP/3" in versions


@contextlib.contextmanager
def silent_http3(serve, pki):
    """A server that advertises HTTP/3 on a port where nobody answers.

    It closes the connection after ``/last`` and ``/only``.
    """
    app = Application()

    @app.get("/")
    async def index(request: AsyncRequest) -> Response:
        return Response(text="ok", headers={"Alt-Svc": f'h3=":{udp.getsockname()[1]}"; ma=60'})

    @app.get("/only")
    async def only(request: AsyncRequest) -> Response:
        response = await index(request)
        response.headers["Connection"] = "close"
        return response

    @app.get("/last")
    async def last(request: AsyncRequest) -> Response:
        return Response(text="ok", headers={"Connection": "close"})

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1", 0))
        with serve(app, tls=pki.server_tls()) as srv:
            yield srv.url(host="localhost")


def http3_race(pki) -> ClientConfig:
    limits = Limits(max_connections=2, pool_shards=1)
    timeout = Timeout(connect=1, pool=3)
    return ClientConfig(trust_env=False, tls=pki.client_tls(), http2=False, http3=True, limits=limits, timeout=timeout)


def pool_of(c: AsyncClient | SyncClient):
    ((pool,),) = (group.pools for group in c._pool._groups.values())
    return pool


def test_a_failed_http3_race_gives_its_slot_back_sync(serve, pki):
    """Its TCP connection closes meanwhile, and nothing else refers to the server."""
    with silent_http3(serve, pki) as url, SyncClient(config=http3_race(pki)) as c:
        c.get(url + "/")
        c.get(url + "/last")
        pool, end = pool_of(c), time.monotonic() + 5
        assert pool.connection_count > 0  # the race is on
        while pool.connection_count or pool.origins:
            assert time.monotonic() < end
            time.sleep(0.01)
        assert c.get(url + "/").text == "ok"


async def test_a_failed_http3_race_gives_its_slot_back_async(serve, pki):
    with silent_http3(serve, pki) as url:
        async with AsyncClient(config=http3_race(pki)) as c:
            await c.get(url + "/")
            await c.get(url + "/last")
            pool = pool_of(c)
            assert pool.connection_count > 0
            async with asyncio.timeout(5):
                while pool.connection_count or pool.origins:
                    await asyncio.sleep(0.01)
            assert (await c.get(url + "/")).text == "ok"


def closing(pki) -> tuple[Application, ClientConfig]:
    """A server with HTTP/3 that closes each TCP connection after a request."""
    app = Application()

    @app.get("/")
    async def index(request: AsyncRequest) -> Response:
        return Response(text="ok", headers={} if request.http_version == "HTTP/3" else {"Connection": "close"})

    @app.get("/keep")
    async def keep(request: AsyncRequest) -> Response:
        return Response(text="ok")

    return app, replace(http3_race(pki), timeout=Timeout(5))


def test_an_http3_race_won_without_a_tcp_connection_sync(serve, pki):
    """The connection stays with its server, and is counted once."""
    app, cfg = closing(pki)
    with serve(app, tls=pki.server_tls(), http3=True) as srv, SyncClient(config=cfg) as c:
        url, end = srv.url(host="localhost") + "/", time.monotonic() + 5
        c.get(url + "keep", http_version=HTTPVersion.HTTP_1_1)
        while c.get(url).http_version != "HTTP/3":
            assert time.monotonic() < end
            time.sleep(0.1)
        pool = pool_of(c)
        while (pool.connection_count, pool.origins) != (1, 1):  # TCP connections may still close
            assert time.monotonic() < end
            time.sleep(0.01)


async def test_an_http3_race_won_without_a_tcp_connection_async(serve, pki):
    app, cfg = closing(pki)
    with serve(app, tls=pki.server_tls(), http3=True) as srv:
        async with AsyncClient(config=cfg) as c, asyncio.timeout(5):
            url = srv.url(host="localhost") + "/"
            await c.get(url + "keep", http_version=HTTPVersion.HTTP_1_1)
            while (await c.get(url)).http_version != "HTTP/3":
                await asyncio.sleep(0.1)
            pool = pool_of(c)
            while (pool.connection_count, pool.origins) != (1, 1):
                await asyncio.sleep(0.01)


def test_a_failed_dial_next_to_an_http3_race_sync(serve, pki):
    """A request dials HTTP/3, and another one HTTP/1.1, next to which the race starts."""
    with silent_http3(serve, pki) as url, SyncClient(config=http3_race(pki)) as c:
        c.get(url + "/only")

        def dial() -> None:
            with contextlib.suppress(TimeoutException):
                c.get(url + "/last")

        thread = threading.Thread(target=dial)
        thread.start()
        time.sleep(0.1)
        c.get(url + "/last", http_version=HTTPVersion.HTTP_1_1)
        thread.join()
        pool, end = pool_of(c), time.monotonic() + 5
        while pool.connection_count or pool.origins:
            assert time.monotonic() < end
            time.sleep(0.01)


async def test_a_failed_dial_next_to_an_http3_race_async(serve, pki):
    with silent_http3(serve, pki) as url:
        async with AsyncClient(config=http3_race(pki)) as c:
            await c.get(url + "/only")
            dial = asyncio.create_task(c.get(url + "/last"))
            await asyncio.sleep(0.1)
            await c.get(url + "/last", http_version=HTTPVersion.HTTP_1_1)
            with contextlib.suppress(TimeoutException):
                await dial
            pool = pool_of(c)
            async with asyncio.timeout(5):
                while pool.connection_count or pool.origins:
                    await asyncio.sleep(0.01)


@contextlib.contextmanager
def two_streams(serve, pki):
    """Each connection takes two requests at a time. ``/{name}`` doesn't end before ``end[name]`` is set."""
    app = make_app()
    app.config = replace(app.config, http3=HTTP3Config(max_streams_bidi=2))
    end = {"long": threading.Event(), "short": threading.Event()}

    @app.get("/events/{name}")
    async def events(request: AsyncRequest) -> AsyncStreamResponse:
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        await resp.write(b"first")
        while not end[request.match_info["name"]].is_set():
            await asyncio.sleep(0.02)
        return resp

    limits = Limits(max_connections_per_host=1, pool_shards=1)
    cfg = ClientConfig(
        trust_env=False, tls=pki.client_tls(), http3=True, http_version=HTTPVersion.HTTP_3, limits=limits
    )
    with serve(app, tls=pki.server_tls(), http3=True) as srv:
        try:
            yield srv.url(host="localhost"), cfg, end["short"]
        finally:
            end["long"].set()


def shortage(c: AsyncClient | SyncClient, url: str) -> int:
    u = c._merge_url(url)
    return pool_of(c).shortage(u.scheme, u.host, u.effective_port)


def test_the_stream_limit_of_http3_sync(serve, pki):
    """The server lets a new request in for each one that ended, and the pool learns of it."""
    with two_streams(serve, pki) as (url, cfg, end), SyncClient(config=cfg) as c:
        with c.stream("GET", url + "/events/long") as r:
            next(r.iter_bytes())
            for _ in range(20):
                assert c.get(url + "/").status_code == 200
            with c.stream("GET", url + "/events/short") as other:
                chunks = other.iter_bytes()
                next(chunks)
                assert shortage(c, url) == _Shortage.STREAMS
                end.set()
                assert not list(chunks)
            until = time.monotonic() + 5
            while shortage(c, url):
                assert time.monotonic() < until
                time.sleep(0.01)
            assert c.get(url + "/").status_code == 200
            assert pool_of(c).connection_count == 1


async def test_the_stream_limit_of_http3_async(serve, pki):
    with two_streams(serve, pki) as (url, cfg, end):
        async with AsyncClient(config=cfg) as c, c.stream("GET", url + "/events/long") as r:
            await anext(r.iter_bytes())
            for _ in range(20):
                assert (await c.get(url + "/")).status_code == 200
            async with c.stream("GET", url + "/events/short") as other:
                chunks = other.iter_bytes()
                await anext(chunks)
                assert shortage(c, url) == _Shortage.STREAMS
                end.set()
                assert not [chunk async for chunk in chunks]
            async with asyncio.timeout(5):
                while shortage(c, url):
                    await asyncio.sleep(0.01)
            assert (await c.get(url + "/")).status_code == 200
            assert pool_of(c).connection_count == 1


def test_busy_udp_port_fails_with_a_clear_error(pki):
    """A fixed port whose UDP side is taken fails clearly instead of serving TCP only.

    (With port 0 the server retries another ephemeral port instead; that race
    cannot be forced from a test.)
    """
    from wirehawk import BindError
    from wirehawk.web import ListenConfig, ServerConfig, SyncServer

    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    port = udp.getsockname()[1]
    try:
        cfg = ServerConfig(listen=(ListenConfig(host="127.0.0.1", port=port, tls=pki.server_tls(), http3=True),))
        server = SyncServer(Application(), cfg)
        # The TCP port of the same number may be taken too (it is not reserved
        # here): either way start must fail and leave nothing running.
        with pytest.raises(BindError, match="bind") as info:
            server.start()
        assert info.value.errno == errno.EADDRINUSE
        assert not server.running
    finally:
        udp.close()


# More than the client queues before it stops returning credit (1 MiB), less than a stream's window.
UNREAD = 3 * 1024 * 1024


def _unread_app() -> Application:
    app = Application()

    @app.get("/")
    async def index(request: AsyncRequest) -> Response:
        return Response(body=b"x" * UNREAD)

    return app


async def test_unread_responses_do_not_use_up_the_connection_window(serve, pki) -> None:
    """A response that ends before the caller reads it gives its flow-control credit back."""
    with serve(_unread_app(), tls=pki.server_tls(), http3=True) as srv:
        async with AsyncClient(tls=pki.client_tls(), http3=True, http_version=HTTPVersion.HTTP_3) as client:
            for _ in range(10):  # 30 MiB; the connection's window is 16 MiB
                async with client.stream("GET", srv.url(host="localhost"), timeout=3) as r:
                    await asyncio.sleep(0.2)  # all of it arrives
                    assert sum([len(chunk) async for chunk in r.iter_bytes()]) == UNREAD


def test_unread_responses_do_not_use_up_the_connection_window_sync(serve, pki) -> None:
    with serve(_unread_app(), tls=pki.server_tls(), http3=True) as srv:
        with SyncClient(tls=pki.client_tls(), http3=True, http_version=HTTPVersion.HTTP_3) as client:
            for _ in range(10):
                with client.stream("GET", srv.url(host="localhost"), timeout=3) as r:
                    time.sleep(0.2)
                    assert sum(len(chunk) for chunk in r.iter_bytes()) == UNREAD
