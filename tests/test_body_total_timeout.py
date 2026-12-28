"""ServerTimeouts.body_total: how long a request body may take to arrive, however steadily it does."""

from __future__ import annotations

import asyncio
import contextlib
import socket
import time
from typing import Any

import pytest
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion
from wirehawk.exceptions import ReadTimeout, WirehawkError
from wirehawk.testing import make_mocked_async_request, make_mocked_sync_request
from wirehawk.web import (
    Application,
    AsyncRequest,
    ExecutionMode,
    HardenedServerConfig,
    HTTP2Config,
    HTTP3Config,
    Response,
    ServerConfig,
    ServerLimits,
    ServerTimeouts,
    SyncRequest,
)

FORMS = pytest.mark.parametrize(
    ("sync", "mode"),
    [(False, ExecutionMode.AUTO), (True, ExecutionMode.AUTO), (True, ExecutionMode.THREADED)],
    ids=["async", "sync", "threaded"],
)
VERSIONS = pytest.mark.parametrize(
    "version", [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2, HTTPVersion.HTTP_3], ids=["h1", "h2", "h3"]
)
STALL = 5.0  # body_read: never reached by a client that sends all the time
STREAMED = ServerLimits(inline_body_limit=0)


def setup(version: HTTPVersion, pki: Any) -> tuple[dict[str, Any], ClientConfig]:
    h3 = version is HTTPVersion.HTTP_3
    client = ClientConfig(trust_env=False, http_version=version, tls=pki.client_tls(), http3=h3)
    return ({"tls": pki.server_tls(), "http3": True} if h3 else {}), client


def make_app(sync: bool, errors: list[ReadTimeout], config: ServerConfig | None = None) -> Application:
    app = Application(config=config)

    async def upload(request: AsyncRequest) -> Response:
        if value := request.headers.get("x-total"):
            request.set_body_total_timeout(float(value))
            assert request.body_total_timeout == float(value)
        try:
            return Response(text=str(len(await request.read())))
        except ReadTimeout as exc:
            errors.append(exc)
            raise

    def upload_sync(request: SyncRequest) -> Response:
        if value := request.headers.get("x-total"):
            request.set_body_total_timeout(float(value))
            assert request.body_total_timeout == float(value)
        try:
            return Response(text=str(len(request.read())))
        except ReadTimeout as exc:
            errors.append(exc)
            raise

    async def busy(request: AsyncRequest) -> Response:
        size, pause = 0, float(request.match_info["pause"])
        async for chunk in request.iter_chunks():
            size += len(chunk)
            await asyncio.sleep(pause)
        return Response(text=str(size))

    def busy_sync(request: SyncRequest) -> Response:
        size, pause = 0, float(request.match_info["pause"])
        for chunk in request.iter_chunks():
            size += len(chunk)
            time.sleep(pause)
        return Response(text=str(size))

    handler: Any = upload_sync if sync else upload
    app.post("/default")(handler)
    app.post("/short", body_total_timeout=0.4)(handler)
    app.post("/long", body_total_timeout=30)(handler)
    slow_handler: Any = busy_sync if sync else busy
    app.post("/busy/{pause}", body_total_timeout=0.8)(slow_handler)
    return app


async def drip(pieces: int = 15, gap: float = 0.1) -> Any:
    for _ in range(pieces):
        yield b"x" * 100
        await asyncio.sleep(gap)


@FORMS
@VERSIONS
async def test_a_slow_body_ends_at_the_total(serve, pki, version, sync, mode) -> None:
    """Every piece starts body_read again, but not the total; the request's wins over the route's over the server's."""
    errors: list[ReadTimeout] = []
    server, client = setup(version, pki)
    timeouts = ServerTimeouts(body_read=STALL, body_total=0.6)

    async def upload(c: AsyncClient, path: str, total: str = "") -> tuple[int, str] | None:
        try:
            r = await c.post(path, content=drip(), headers={"x-total": total} if total else {}, timeout=10)
        except WirehawkError:  # HTTP/1.1: the connection closes while the client still sends
            return None
        return r.status_code, r.text

    with serve(make_app(sync, errors), mode=mode, timeouts=timeouts, **server) as srv:
        async with AsyncClient(config=client, base_url=srv.url(host="localhost") if server else srv.url()) as c:
            got = await asyncio.gather(
                upload(c, "/long"),
                upload(c, "/short", "30"),
                upload(c, "/default"),
                upload(c, "/short"),
                upload(c, "/long", "0.3"),
            )
    assert got[:2] == [(200, "1500")] * 2
    for answer in got[2:]:
        assert answer is None or answer[0] == 408
    assert [str(exc) for exc in errors] == ["request body took too long"] * 3


@FORMS
@VERSIONS
async def test_off_by_default(serve, pki, version, sync, mode) -> None:
    errors: list[ReadTimeout] = []
    server, client = setup(version, pki)
    with serve(make_app(sync, errors), mode=mode, timeouts=ServerTimeouts(body_read=0.5), **server) as srv:
        async with AsyncClient(config=client, base_url=srv.url(host="localhost") if server else srv.url()) as c:
            assert (await c.post("/default", content=drip(), timeout=10)).text == "1500"
    assert errors == []


@FORMS
@VERSIONS
async def test_a_slow_handler_is_not_the_clients_fault(serve, pki, version, sync, mode) -> None:
    """The handler takes twice the total for a body that its client would send at once."""
    server, client = setup(version, pki)
    size = 64 * 1024
    http2 = HTTP2Config(initial_window_size=4 * size, connection_window_size=4 * size)
    http3 = HTTP3Config(initial_max_data=4 * size, initial_max_stream_data=4 * size)
    config = ServerConfig(limits=ServerLimits(body_high_water=4 * size), http2=http2, http3=http3)

    async def body() -> Any:
        for _ in range(32):
            yield b"x" * size

    with serve(make_app(sync, [], config), mode=mode, **server) as srv:
        async with AsyncClient(config=client, base_url=srv.url(host="localhost") if server else srv.url()) as c:
            start = time.monotonic()
            assert (await c.post("/busy/0.05", content=body(), timeout=20)).text == str(32 * size)
            assert time.monotonic() - start > 1.2  # 32 pieces, a few of which may arrive as one


@FORMS
@VERSIONS
@pytest.mark.parametrize("gap", [0.001, 0.008], ids=["faster", "as-fast"])
async def test_tiny_pieces_do_not_hide_behind_the_handler(serve, pki, version, sync, mode, gap) -> None:
    """There is always a piece when the handler, 10 ms busy with each, comes back: the client is slow all the same."""
    server, client = setup(version, pki)

    async def body() -> Any:
        for _ in range(int(4 / gap)):
            yield b"x"
            await asyncio.sleep(gap)

    with serve(make_app(sync, []), mode=mode, timeouts=ServerTimeouts(body_read=STALL), **server) as srv:
        async with AsyncClient(config=client, base_url=srv.url(host="localhost") if server else srv.url()) as c:
            start = time.monotonic()
            with contextlib.suppress(WirehawkError):  # HTTP/1.1: the connection closes while the client still sends
                assert (await c.post("/busy/0.01", content=body(), timeout=20)).status_code == 408
            assert 0.7 < time.monotonic() - start < 3


@FORMS
def test_the_stall_limit_still_applies(serve, sync, mode) -> None:
    errors: list[ReadTimeout] = []
    timeouts = ServerTimeouts(body_read=0.3, body_total=30)
    with serve(make_app(sync, errors), mode=mode, timeouts=timeouts, limits=STREAMED) as srv:
        assert send_slowly(srv, [b"abc"]).startswith(b"HTTP/1.1 408 ")
    assert [str(exc) for exc in errors] == ["request body read timeout"]


async def test_a_cancelled_read_does_not_stop_the_clock(serve) -> None:
    outcome: list[str] = []
    app = Application()

    @app.post("/", body_total_timeout=0.6)
    async def handler(request: AsyncRequest) -> Response:
        with pytest.raises(TimeoutError):
            async with asyncio.timeout(0.1):
                await request.read()
        await asyncio.sleep(0.7)
        try:
            await request.read()
        except ReadTimeout as exc:
            outcome.append(str(exc))
            raise
        return Response()

    with serve(app, limits=STREAMED, timeouts=ServerTimeouts(body_read=STALL)) as srv:
        a = srv.server.addresses[0]
        reader, writer = await asyncio.open_connection(a.host, a.port)
        writer.write(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nabc")
        assert (await asyncio.wait_for(reader.read(), 5)).startswith(b"HTTP/1.1 408 ")
        writer.close()
    assert outcome == ["request body took too long"]


@FORMS
def test_time_without_a_limit_does_not_count(serve, sync, mode) -> None:
    app = Application()

    def limit(request: Any, pieces: int) -> None:
        if pieces == 1:
            request.set_body_total_timeout(None)
        elif pieces == 9:
            request.set_body_total_timeout(0.7)

    @app.post("/default", body_total_timeout=0.7)
    async def handler(request: AsyncRequest) -> Response:
        pieces = 0
        async for _ in request.iter_chunks():
            pieces += 1
            limit(request, pieces)
        return Response(text=str(pieces))

    def handler_sync(request: SyncRequest) -> Response:
        pieces = 0
        for _ in request.iter_chunks():
            pieces += 1
            limit(request, pieces)
        return Response(text=str(pieces))

    if sync:
        app = Application()
        app.post("/default", body_total_timeout=0.7)(handler_sync)
    with serve(app, mode=mode, limits=STREAMED, timeouts=ServerTimeouts(body_read=STALL)) as srv:
        assert send_slowly(srv, [b"x"] * 10, 0.15).endswith(b"\r\n\r\n10")


@VERSIONS
async def test_a_websocket_has_no_total(serve, pki, version) -> None:
    app = Application()

    @app.websocket("/ws")
    async def echo(request: AsyncRequest) -> None:
        ws = await request.websocket()
        async for message in ws:
            await ws.send_text(message.data)

    server, client = setup(version, pki)
    with serve(app, timeouts=ServerTimeouts(body_total=0.3), **server) as srv:
        url = srv.url(host="localhost") if server else srv.url()
        async with AsyncClient(config=client) as c, await c.websocket(url + "/ws") as ws:
            for _ in range(3):
                await asyncio.sleep(0.25)
                await ws.send_text("hi")
                assert (await ws.receive()).data == "hi"


# ------------------------------------------------------------------ bodies received before the handler


def send_slowly(srv: Any, pieces: list[bytes], gap: float = 0.0) -> bytes:
    """Send ``pieces`` of the declared 10 bytes; all the server sends until EOF."""
    a = srv.server.addresses[0]
    out = b""
    with socket.create_connection((a.host, a.port), timeout=8) as s:
        s.sendall(b"POST /default HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 10\r\n\r\n")
        with contextlib.suppress(ConnectionError):  # the server may close before all is sent
            for piece in pieces:
                s.sendall(piece)
                time.sleep(gap)
        with contextlib.suppress(ConnectionError):
            while chunk := s.recv(65536):
                out += chunk
    return out


def test_http1_small_body_that_keeps_coming(serve) -> None:
    """body_read bounds a stall: 1.5 s of steady progress is none, also before the handler starts."""
    with serve(make_app(True, []), timeouts=ServerTimeouts(body_read=0.6)) as srv:
        assert send_slowly(srv, [b"x"] * 10, 0.15).endswith(b"\r\n\r\n10")


def test_http1_small_body_that_stops(serve) -> None:
    with serve(make_app(True, []), timeouts=ServerTimeouts(body_read=0.4)) as srv:
        start = time.monotonic()
        assert send_slowly(srv, [b"x"] * 3, 0.1) == b""
        assert time.monotonic() - start < 3


def test_http1_small_body_ends_at_the_total(serve) -> None:
    with serve(make_app(True, []), timeouts=ServerTimeouts(body_read=STALL, body_total=0.5)) as srv:
        start = time.monotonic()
        assert send_slowly(srv, [b"x"] * 10, 0.15) == b""
        assert time.monotonic() - start < 3


@pytest.mark.parametrize("version", [HTTPVersion.HTTP_2, HTTPVersion.HTTP_3], ids=["h2", "h3"])
async def test_small_body_on_a_stream_ends_at_the_total(serve, pki, version) -> None:
    """The stream is reset, the connection stays."""
    server, client = setup(version, pki)
    timeouts = ServerTimeouts(body_read=30, body_total=0.5)
    with serve(make_app(False, []), timeouts=timeouts, **server) as srv:
        async with AsyncClient(config=client, base_url=srv.url(host="localhost") if server else srv.url()) as c:
            start = time.monotonic()
            with pytest.raises(WirehawkError):
                await c.post("/default", content=drip(50), headers={"content-length": "5000"}, timeout=10)
            assert time.monotonic() - start < 4
            assert (await c.post("/default", content=b"abc")).text == "3"


# ------------------------------------------------------------------ configuration


def test_defaults() -> None:
    assert ServerConfig().timeouts.body_total is None
    assert ServerTimeouts().to_native().body_total == 0
    assert ServerTimeouts(body_total=5).to_native().body_total == 5
    assert HardenedServerConfig().timeouts == ServerTimeouts(body_total=300)
    assert HardenedServerConfig(timeouts=ServerTimeouts()).timeouts.body_total is None


@pytest.mark.parametrize("make", [make_mocked_async_request, make_mocked_sync_request], ids=["async", "sync"])
def test_mocked_request(make: Any) -> None:
    assert make("POST", "/").body_total_timeout is None
    app = Application(config=ServerConfig(timeouts=ServerTimeouts(body_total=7)))
    request = make("POST", "/", app=app)
    assert request.body_total_timeout == 7
    request.set_body_total_timeout(3)
    assert request.body_total_timeout == 3
    request.set_body_total_timeout(None)
    assert request.body_total_timeout is None
    for bad, error in ((0, ValueError), (float("inf"), ValueError), ("5", TypeError)):
        with pytest.raises(error, match="body_total_timeout"):
            request.set_body_total_timeout(bad)
