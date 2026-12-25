"""``fresh_connection=True``: a connection opened for one request alone."""

from __future__ import annotations

import asyncio
import contextlib
import random
import socket
import threading
import time
from collections.abc import AsyncIterator, Iterator
from typing import Any

import pytest
from wirehawk import ConnectionClosedError, PoolTimeout
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, Limits, SyncClient, Timeout
from wirehawk.web import Application, AsyncRequest, Response

VERSIONS = pytest.mark.parametrize(
    "version", [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2, HTTPVersion.HTTP_3], ids=["h1", "h2", "h3"]
)


def make_app() -> Application:
    app = Application()

    @app.post("/peer")
    @app.get("/peer")
    async def peer(request: AsyncRequest) -> Response:
        # The client's source port names the connection the request came on.
        body = await request.read()
        return Response(text=f"{request.remote_address.port} {request.headers.get('connection', '-')} {len(body)}")

    @app.get("/slow")
    async def slow(request: AsyncRequest) -> Response:
        await asyncio.sleep(0.4)
        return Response(text=f"{request.remote_address.port}")

    @app.get("/redirect")
    async def redirect(request: AsyncRequest) -> Response:
        headers = {"Location": "/peer", "X-Port": str(request.remote_address.port)}
        return Response(status=302, headers=headers)

    return app


def make_hold_app(release: threading.Event) -> Application:
    app = make_app()

    @app.get("/hold")
    async def held(request: AsyncRequest) -> Response:
        while not release.is_set():
            await asyncio.sleep(0.01)
        return Response(text=f"{request.remote_address.port}")

    return app


def setup(version: HTTPVersion, pki: Any, **limits: Any) -> tuple[dict[str, Any], ClientConfig]:
    """Server options and the client's config; HTTP/2 is h2c with prior knowledge."""
    http3 = version is HTTPVersion.HTTP_3
    config = ClientConfig(
        trust_env=False,
        http_version=version,
        http3=http3,
        tls=pki.client_tls(),
        limits=Limits(pool_shards=1, **limits),
    )
    return {"tls": pki.server_tls(), "http3": True} if http3 else {}, config


def connections(c: SyncClient | AsyncClient) -> int:
    return sum(p.connection_count for group in c._pool._groups.values() for p in group.pools)


def wait_connections(c: SyncClient | AsyncClient, least: int, most: int | None = None) -> None:
    """Wait until ``least`` to ``most`` (default: exactly ``least``) connections are open."""
    most = least if most is None else most
    deadline = time.monotonic() + 5
    while not least <= connections(c) <= most and time.monotonic() < deadline:
        time.sleep(0.01)
    assert least <= connections(c) <= most


def port(text: str) -> str:
    return text.split(maxsplit=1)[0]


def chunks() -> Iterator[bytes]:
    yield b"live "
    yield b"audio"


async def achunks() -> AsyncIterator[bytes]:
    for chunk in chunks():
        yield chunk


@VERSIONS
def test_own_connection_sync(serve, pki, version) -> None:
    options, config = setup(version, pki)
    with serve(make_app(), **options) as srv, SyncClient(config=config) as c:
        url = srv.url(host="localhost") + "/peer" if options else srv.url() + "/peer"
        pooled = port(c.get(url).text)
        fresh = [c.post(url, content=chunks(), fresh_connection=True).text for _ in range(3)]
        assert len({pooled, *map(port, fresh)}) == 4
        assert [t.split()[2] for t in fresh] == ["10"] * 3
        if version is HTTPVersion.HTTP_1_1:
            assert [t.split()[1] for t in fresh] == ["close"] * 3
        assert port(c.get(url).text) == pooled  # the pooled one stays
        with c.stream("GET", url, fresh_connection=True) as r:
            assert port(r.read().decode()) not in {pooled, *map(port, fresh)}
        wait_connections(c, 1)


@VERSIONS
async def test_own_connection_async(serve, pki, version) -> None:
    options, config = setup(version, pki)
    with serve(make_app(), **options) as srv:
        async with AsyncClient(config=config) as c:
            url = srv.url(host="localhost") + "/peer" if options else srv.url() + "/peer"
            pooled = port((await c.get(url)).text)
            # Together with ordinary requests: those share the pooled connection where they can.
            got = await asyncio.gather(
                *(c.post(url, content=achunks(), fresh_connection=True) for _ in range(4)),
                *(c.get(url) for _ in range(4)),
            )
            fresh, ordinary = {port(r.text) for r in got[:4]}, {port(r.text) for r in got[4:]}
            assert len(fresh) == 4
            assert not fresh & (ordinary | {pooled})
            if version is not HTTPVersion.HTTP_1_1:
                assert ordinary == {pooled}
            async with c.stream("GET", url, fresh_connection=True) as r:
                assert port((await r.read()).decode()) not in fresh | ordinary | {pooled}
            # HTTP/1.1: the pool dials for each of the four ordinary requests, but one may be
            # served by a connection that became free first. Its own then stays idle.
            most = 4 if version is HTTPVersion.HTTP_1_1 else 1
            await asyncio.to_thread(wait_connections, c, len(ordinary | {pooled}), most)
            assert port((await c.get(url)).text) not in fresh


def test_redirect_uses_a_fresh_connection_too(serve) -> None:
    with serve(make_app()) as srv, SyncClient(trust_env=False) as c:
        pooled = port(c.get(srv.url() + "/peer").text)
        r = c.get(srv.url() + "/redirect", fresh_connection=True)
        assert len({pooled, r.history[0].headers["x-port"], port(r.text)}) == 3


@contextlib.contextmanager
def closing_server() -> Iterator[int]:
    """Answers the first request of a connection, offers keep-alive, and closes when a second one arrives."""

    def handle(s: socket.socket) -> None:
        with s:
            data = b""
            while not data.endswith((b"\r\n\r\n", b"0\r\n\r\n")) or (b"chunked" in data and b"0\r\n\r\n" not in data):
                data += s.recv(65536)
            s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            s.recv(1)

    over = threading.Event()

    def accept() -> None:
        while True:
            conn, _ = listener.accept()
            if over.is_set():
                conn.close()
                return
            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    with socket.create_server(("127.0.0.1", 0)) as listener:
        accepting = threading.Thread(target=accept, daemon=True)
        accepting.start()
        try:
            yield listener.getsockname()[1]
        finally:
            # The thread ends before the listener closes, or its accept() could take a connection of the next
            # test, whose listener may have the same descriptor (seen with musl, which calls the system twice).
            over.set()
            with contextlib.suppress(OSError):
                socket.create_connection(listener.getsockname(), timeout=5).close()
            accepting.join(5)


async def test_streamed_body_survives_a_closing_keepalive_connection() -> None:
    with closing_server() as p:
        async with AsyncClient(trust_env=False) as c:
            url = f"http://127.0.0.1:{p}/"
            assert (await c.get(url)).text == "ok"
            with pytest.raises(ConnectionClosedError):
                await c.post(url, content=achunks())  # on the pooled connection
            assert (await c.get(url)).text == "ok"
            assert (await c.post(url, content=achunks(), fresh_connection=True)).text == "ok"


@pytest.mark.parametrize("limit", ["max_connections", "max_connections_per_host"])
@VERSIONS
def test_limits_evict_an_idle_connection(serve, pki, version, limit) -> None:
    options, config = setup(version, pki, **{limit: 1})
    with serve(make_app(), **options) as srv, SyncClient(config=config) as c:
        url = srv.url(host="localhost") + "/peer" if options else srv.url() + "/peer"
        ports = [port(c.get(url, fresh_connection=i % 2 == 1).text) for i in range(5)]
        assert len(set(ports)) == 5
        assert connections(c) == 1


@pytest.mark.parametrize("limit", ["max_connections", "max_connections_per_host"])
async def test_limits_wait_for_a_busy_connection(serve, limit) -> None:
    hold = threading.Event()
    config = ClientConfig(trust_env=False, limits=Limits(pool_shards=1, **{limit: 1}))
    with serve(make_hold_app(hold)) as srv:
        async with AsyncClient(config=config) as c:
            busy = asyncio.create_task(c.get(srv.url() + "/hold"))
            await asyncio.sleep(0.1)
            with pytest.raises(PoolTimeout):
                await c.get(srv.url() + "/peer", fresh_connection=True, timeout=Timeout(pool=0.1))
            fresh = asyncio.create_task(c.get(srv.url() + "/peer", fresh_connection=True))
            await asyncio.sleep(0.1)
            hold.set()
            assert port((await fresh).text) != (await busy).text


@pytest.mark.parametrize(
    "special",
    [{"fresh_connection": True}, {"http_version": HTTPVersion.HTTP_2}],
    ids=["fresh", "h2"],
)
async def test_origins_do_not_wait_for_each_other(serve, special) -> None:
    """The oldest request cannot use the connection that becomes idle; a younger one leaves it to another origin."""
    config = ClientConfig(trust_env=False, limits=Limits(pool_shards=1, max_connections=1), timeout=Timeout(pool=3))
    with serve(make_app()) as one, serve(make_app()) as two:
        async with AsyncClient(config=config) as c:
            tasks = []
            for url, options in (
                (one.url() + "/slow", {}),
                (one.url() + "/peer", special),
                (two.url() + "/peer", {}),
                (one.url() + "/peer", {}),
            ):
                tasks.append(asyncio.create_task(c.get(url, **options)))
                await asyncio.sleep(0.05)
            assert [r.status_code for r in await asyncio.gather(*tasks)] == [200] * 4


@pytest.mark.parametrize("fresh", [True, False], ids=["fresh", "pooled"])
@pytest.mark.parametrize("blocked_by", ["per_host_limit", "dial"])
async def test_idle_connection_is_left_only_to_a_request_that_needs_it(serve, pki, blocked_by, fresh) -> None:
    """Another origin's oldest request waits, but not for a slot: a younger one that does has no claim on this one's."""
    release_other, release = threading.Event(), threading.Event()
    per_host = blocked_by == "per_host_limit"
    limits = {"max_connections": 3, "max_connections_per_host": 2} if per_host else {"max_connections": 2}
    config = ClientConfig(
        trust_env=False,
        http3=False,
        tls=pki.client_tls(),
        limits=Limits(pool_shards=1, **limits),
        timeout=Timeout(pool=3, connect=10),
    )
    with (
        serve(make_hold_app(release_other)) as other,
        serve(make_hold_app(release)) as srv,
        socket.create_server(("127.0.0.1", 0)) as silent,  # never answers the TLS handshake
    ):
        url = other.url() if per_host else f"https://localhost:{silent.getsockname()[1]}"
        async with AsyncClient(config=config) as c:
            tasks = [asyncio.create_task(c.get(other.url() + "/hold")) for _ in range(2 if per_host else 0)]
            busy = asyncio.create_task(c.get(srv.url() + "/hold"))
            await asyncio.sleep(0.2)
            tasks.append(asyncio.create_task(c.get(url + "/peer")))  # held by its limit, or being dialled
            await asyncio.sleep(0.05)
            waiting = asyncio.create_task(c.get(srv.url() + "/peer"))
            await asyncio.sleep(0.05)
            tasks.append(asyncio.create_task(c.get(url + "/peer", fresh_connection=fresh)))  # younger than `waiting`
            await asyncio.sleep(0.05)
            release.set()
            assert port((await waiting).text) == (await busy).text
            release_other.set()
            if not per_host:
                for task in tasks:
                    task.cancel()
            got = await asyncio.gather(*tasks, return_exceptions=True)
            assert not per_host or [r.status_code for r in got] == [200] * 4


async def test_mixed_requests_at_the_limit(serve) -> None:
    config = ClientConfig(trust_env=False, limits=Limits(pool_shards=1, max_connections=2), timeout=Timeout(pool=8))
    rng = random.Random(104)
    with serve(make_app()) as a, serve(make_app()) as b, serve(make_app()) as d:
        async with AsyncClient(config=config) as c:
            got = await asyncio.gather(
                *(c.get(rng.choice([a, b, d]).url() + "/peer", fresh_connection=rng.random() < 0.5) for _ in range(200))
            )
            assert {r.status_code for r in got} == {200}
            assert connections(c) <= 2


async def test_cancelled_request_leaves_no_connection(serve, pki) -> None:
    """The connection dialled for a request that is gone is closed, not pooled."""
    with serve(make_app(), tls=pki.server_tls()) as srv, socket.create_server(("127.0.0.1", 0)) as listener:
        target = int(srv.url().rsplit(":", 1)[1])
        release = asyncio.Event()

        async def pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                while data := await reader.read(65536):
                    writer.write(data)
            finally:  # also after a reset: the client may close with something unread
                writer.close()

        async def relay(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            await release.wait()  # holds the TLS handshake back
            up_reader, up_writer = await asyncio.open_connection("127.0.0.1", target)
            await asyncio.gather(pipe(reader, up_writer), pipe(up_reader, writer), return_exceptions=True)
            closed.set()

        closed = asyncio.Event()
        server = await asyncio.start_server(relay, sock=listener)
        async with server, AsyncClient(trust_env=False, tls=pki.client_tls()) as c:
            url = f"https://localhost:{listener.getsockname()[1]}/peer"
            task = asyncio.create_task(c.get(url, fresh_connection=True))
            await asyncio.sleep(0.2)
            assert connections(c) == 1  # dialling
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            release.set()
            await asyncio.wait_for(closed.wait(), 5)
            await asyncio.to_thread(wait_connections, c, 0)
