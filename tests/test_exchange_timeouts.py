"""Write and body read timeouts of a single response, request or route."""

from __future__ import annotations

import asyncio
import dataclasses
import logging
import queue
import socket
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion
from wirehawk.exceptions import ConnectionClosedError, ReadTimeout, WirehawkError
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncStreamResponse,
    ExecutionMode,
    FileResponse,
    HTTP3Config,
    Response,
    RouteTableDef,
    ServerTimeouts,
    StreamResponse,
    SyncRequest,
    SyncStreamResponse,
)

# More than the client, the server and the kernel's socket buffers hold together.
SIZE = 48 * 1024 * 1024
CHUNK = b"x" * (1024 * 1024)
SHORT, LONG = 0.5, 30.0
PAUSE = 2.5  # the server checks HTTP/2 and HTTP/3 streams once a second

pytestmark = pytest.mark.timeout(30)  # several pauses and large downloads: slow runners need longer

VERSIONS = pytest.mark.parametrize(
    "version", [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2, HTTPVersion.HTTP_3], ids=["h1", "h2", "h3"]
)
FORMS = pytest.mark.parametrize(
    ("sync", "mode"),
    [(False, ExecutionMode.AUTO), (True, ExecutionMode.AUTO), (True, ExecutionMode.THREADED)],
    ids=["async", "sync", "threaded"],
)


@pytest.fixture
def big_file(tmp_path: Path) -> Path:
    path = tmp_path / "big.bin"
    with path.open("wb") as f:
        f.truncate(SIZE)
    return path


def setup(version: HTTPVersion, pki: Any) -> tuple[dict[str, Any], ClientConfig]:
    if version is HTTPVersion.HTTP_3:
        return {"tls": pki.server_tls(), "http3": True}, ClientConfig(
            trust_env=False, tls=pki.client_tls(), http3=True, http_version=version
        )
    return {}, ClientConfig(trust_env=False, http_version=version)


def set_timeout(resp: StreamResponse, headers: Any) -> StreamResponse:
    if value := headers.get("x-write-timeout"):
        resp.write_timeout = float(value)
    return resp


def download_app(sync: bool, big_file: Path, route_timeout: float | None = None) -> Application:
    """/body, /stream and /file send SIZE bytes; x-write-timeout sets the response's timeout."""
    app = Application()

    def body(request: Any) -> StreamResponse:
        return set_timeout(Response(body=b"x" * SIZE), request.headers)

    def file(request: Any) -> StreamResponse:
        return set_timeout(FileResponse(big_file), request.headers)

    async def body_async(request: AsyncRequest) -> StreamResponse:
        return body(request)

    async def file_async(request: AsyncRequest) -> StreamResponse:
        return file(request)

    def stream_sync(request: SyncRequest) -> StreamResponse:
        resp = SyncStreamResponse()
        set_timeout(resp, request.headers)
        resp.prepare(request)
        for _ in range(SIZE // len(CHUNK)):
            resp.write(CHUNK)
        resp.write_eof()
        return resp

    async def stream_async(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse()
        set_timeout(resp, request.headers)
        await resp.prepare(request)
        for _ in range(SIZE // len(CHUNK)):
            await resp.write(CHUNK)
        await resp.write_eof()
        return resp

    app.get("/body", write_timeout=route_timeout)(body if sync else body_async)
    app.get("/stream", write_timeout=route_timeout)(stream_sync if sync else stream_async)
    app.get("/file", write_timeout=route_timeout)(file if sync else file_async)
    return app


async def paused_download(client: AsyncClient, url: str, headers: dict[str, str] | None = None) -> int:
    """Read a little, stop reading for PAUSE seconds, read the rest; the number of bytes that came."""
    got = 0
    try:
        async with client.stream("GET", url, headers=headers or {}, timeout=10) as r:
            assert r.status_code == 200
            async for chunk in r.iter_bytes():
                if not got:
                    await asyncio.sleep(PAUSE)
                got += len(chunk)
    except WirehawkError:
        pass
    return got


@FORMS
@VERSIONS
async def test_response_write_timeout(serve, pki, big_file, caplog, version, sync, mode) -> None:
    caplog.set_level(logging.DEBUG, logger="wirehawk.web")
    server, client = setup(version, pki)
    app = download_app(sync, big_file)
    with serve(app, mode=mode, timeouts=ServerTimeouts(write=SHORT), **server) as srv:
        async with AsyncClient(config=client) as c:
            url = srv.url(host="localhost") if server else srv.url()
            patient = {"x-write-timeout": str(LONG)}
            paths = ("/body", "/stream", "/file")
            # At the same time: on HTTP/2 and HTTP/3 the streams share a connection.
            got = await asyncio.gather(
                *(paused_download(c, url + path, patient) for path in paths),
                *(paused_download(c, url + path) for path in paths),
            )
    assert got[:3] == [SIZE] * 3
    assert all(n < SIZE for n in got[3:]), got  # the others keep the server's timeout
    # The handler sees a lost client (ConnectionClosedError): no error, no traceback.
    assert [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING] == []
    assert "Aborted GET /stream" in caplog.text


@VERSIONS
async def test_response_write_timeout_may_be_shorter(serve, pki, big_file, version) -> None:
    server, client = setup(version, pki)
    with serve(download_app(False, big_file), **server) as srv:
        async with AsyncClient(config=client) as c:
            url = srv.url(host="localhost") if server else srv.url()
            assert await paused_download(c, url + "/body", {"x-write-timeout": str(SHORT)}) < SIZE


@VERSIONS
async def test_route_write_timeout(serve, pki, big_file, version) -> None:
    """The route's applies unless the response has its own; add_static() takes one as well."""
    server, client = setup(version, pki)
    app = download_app(False, big_file, route_timeout=LONG)
    app.add_static("/static", big_file.parent, write_timeout=LONG)
    app.add_static("/impatient", big_file.parent)
    with serve(app, timeouts=ServerTimeouts(write=SHORT), **server) as srv:
        async with AsyncClient(config=client) as c:
            url = srv.url(host="localhost") if server else srv.url()
            got = await asyncio.gather(
                paused_download(c, url + "/body"),
                paused_download(c, url + "/static/big.bin"),
                paused_download(c, url + "/body", {"x-write-timeout": str(SHORT)}),
                paused_download(c, url + "/impatient/big.bin"),
            )
    assert got[:2] == [SIZE] * 2
    assert all(n < SIZE for n in got[2:]), got


def test_http1_pipelined_responses_keep_their_own_timeout(serve) -> None:
    """A small response with a short timeout, queued before a patient one, does not cut that short."""
    app = Application()

    @app.get("/small")
    async def small(request: AsyncRequest) -> Response:
        return Response(text="small")

    @app.get("/big", write_timeout=LONG)
    async def big(request: AsyncRequest) -> Response:
        return Response(body=b"x" * SIZE)

    with (
        serve(app, timeouts=ServerTimeouts(write=SHORT)) as srv,
        socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=5) as s,
    ):
        s.sendall(b"GET /small HTTP/1.1\r\nHost: x\r\n\r\nGET /big HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        time.sleep(PAUSE)
        got = 0
        while chunk := s.recv(1 << 20):
            got += len(chunk)
    assert got > SIZE


async def test_http3_paused_client_outlives_the_idle_timeout(serve, pki, big_file) -> None:
    """A client that takes nothing may send nothing either: the QUIC idle timeout must not end the response."""
    server, client = setup(HTTPVersion.HTTP_3, pki)
    app = download_app(False, big_file, route_timeout=LONG)
    app.config = dataclasses.replace(app.config, http3=HTTP3Config(idle_timeout=PAUSE / 1.25))
    with serve(app, **server) as srv:
        async with AsyncClient(config=client) as c:
            assert await paused_download(c, srv.url(host="localhost") + "/body") == SIZE


# ------------------------------------------------------------------ reading the body


def upload_app(sync: bool, errors: list[tuple[float, BaseException]]) -> Application:
    """/short and /long have their own body_read_timeout; x-timeout sets one for the request."""
    app = Application()

    def apply(request: Any) -> None:
        if value := request.headers.get("x-timeout"):
            request.set_body_read_timeout(float(value))
            assert request.body_read_timeout == float(value)

    async def upload(request: AsyncRequest) -> Response:
        apply(request)
        try:
            return Response(text=str(len(await request.read())))
        except ReadTimeout as exc:
            errors.append((request.body_read_timeout, exc))
            raise

    def upload_sync(request: SyncRequest) -> Response:
        apply(request)
        try:
            return Response(text=str(len(request.read())))
        except ReadTimeout as exc:
            errors.append((request.body_read_timeout, exc))
            raise

    handler: Any = upload_sync if sync else upload
    app.post("/short", body_read_timeout=0.3)(handler)
    app.post("/long", body_read_timeout=LONG)(handler)
    app.post("/default")(handler)
    return app


@FORMS
@VERSIONS
async def test_body_read_timeout(serve, pki, version, sync, mode) -> None:
    errors: list[tuple[float, BaseException]] = []
    server, client = setup(version, pki)

    async def upload(c: AsyncClient, url: str, headers: dict[str, str] | None = None, stall: float = 1.2) -> str | None:
        async def body() -> Any:
            yield b"a" * 1000
            await asyncio.sleep(stall)
            yield b"b" * 1000

        try:
            return (await c.post(url, content=body(), headers=headers or {}, timeout=10)).text
        except WirehawkError:
            return None

    with serve(upload_app(sync, errors), mode=mode, timeouts=ServerTimeouts(body_read=0.6), **server) as srv:
        async with AsyncClient(config=client) as c:
            url = srv.url(host="localhost") if server else srv.url()
            got = await asyncio.gather(
                upload(c, url + "/long"),
                upload(c, url + "/default", {"x-timeout": str(LONG)}),
                upload(c, url + "/short", {"x-timeout": str(LONG)}),  # the request's wins
                upload(c, url + "/default"),
                upload(c, url + "/short"),
                upload(c, url + "/long", {"x-timeout": "0.2"}),
            )
    assert got[:3] == ["2000"] * 3
    assert "2000" not in got[3:]
    assert sorted(timeout for timeout, _ in errors) == [0.2, 0.3, 0.6]


# ------------------------------------------------------------------ API


def registrations(path: str, **options: Any) -> Iterator[Callable[[], object]]:
    async def handler(request: AsyncRequest) -> Response:
        return Response()

    app, routes = Application(), RouteTableDef()
    yield lambda: app.get(path, **options)(handler)
    yield lambda: app.add_route("PUT", path, handler, **options)
    yield lambda: app.router.add_route("POST", path, handler, **options)
    yield lambda: routes.view(path, **options)(handler)


@pytest.mark.parametrize("option", ["write_timeout", "body_read_timeout", "body_total_timeout"])
@pytest.mark.parametrize(
    ("bad", "error"),
    [
        (0, ValueError),
        (-1, ValueError),
        (float("inf"), ValueError),
        (float("nan"), ValueError),
        (10**400, ValueError),
        ("5", TypeError),
        (True, TypeError),
    ],
)
def test_invalid_timeouts(option: str, bad: Any, error: type[Exception]) -> None:
    for register in registrations("/", **{option: bad}):
        with pytest.raises(error, match=option):
            register()
    if option == "write_timeout":
        resp = Response()
        with pytest.raises(error, match=option):
            resp.write_timeout = bad
        assert resp.write_timeout is None


def test_routes_keep_their_timeouts() -> None:
    routes = RouteTableDef()

    @routes.post("/", max_body_size=5, body_read_timeout=1, write_timeout=2.5)
    async def handler(request: AsyncRequest) -> Response:
        return Response()

    app = Application()
    app.add_routes(routes)
    (route,) = app.router
    assert (route.max_body_size, route.body_read_timeout, route.write_timeout) == (5, 1, 2.5)


@pytest.mark.parametrize("sync", [False, True], ids=["async", "sync"])
def test_write_timeout_is_set_before_the_response_starts(serve, sync: bool) -> None:
    app = Application()
    seen: list[str] = []

    def late(resp: StreamResponse) -> None:
        with pytest.raises(RuntimeError, match="before the response is prepared") as info:
            resp.write_timeout = 5
        seen.append(str(info.value))

    if sync:

        @app.get("/")
        def handler_sync(request: SyncRequest) -> StreamResponse:
            resp = SyncStreamResponse()
            resp.prepare(request)
            late(resp)
            return resp

    else:

        @app.get("/")
        async def handler(request: AsyncRequest) -> StreamResponse:
            resp = AsyncStreamResponse()
            await resp.prepare(request)
            late(resp)
            return resp

    # A hook runs before the head goes out: it may still set the timeout.
    app.on_response_prepare.append(lambda request, response: setattr(response, "write_timeout", 5))
    with serve(app) as srv, socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=5) as s:
        s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        while s.recv(65536):
            pass
    assert len(seen) == 1


@pytest.mark.parametrize("chunk", [16 * 1024, 1024 * 1024])
@FORMS
def test_http2_stalled_connection_ends_each_response_after_its_own_timeout(serve, sync, mode, chunk) -> None:
    """A patient response keeps the connection open, not the handlers of the others."""
    import h2.config
    import h2.connection
    import h2.settings

    app = Application()
    failed: dict[str, float] = {}
    started: dict[str, float] = {}
    # Both heads go out before either body fills the socket: a stalled head would time out in
    # prepare(), not in the write that is measured here.
    prepared_async = asyncio.Barrier(2)
    prepared_sync = threading.Barrier(2, timeout=5)

    async def stream_async(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        async with asyncio.timeout(5):
            await prepared_async.wait()
        try:
            while True:
                started[request.path] = time.monotonic()
                await resp.write(b"x" * chunk)
        except ConnectionClosedError:
            failed[request.path] = time.monotonic() - started[request.path]
            raise

    def stream_sync(request: SyncRequest) -> StreamResponse:
        resp = SyncStreamResponse()
        resp.prepare(request)
        prepared_sync.wait()
        try:
            while True:
                started[request.path] = time.monotonic()
                resp.write(b"x" * chunk)
        except ConnectionClosedError:
            failed[request.path] = time.monotonic() - started[request.path]
            raise

    stream = stream_sync if sync else stream_async
    app.get("/patient", write_timeout=6)(stream)
    app.get("/short")(stream)
    conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=True))
    conn.initiate_connection()
    conn.update_settings({h2.settings.SettingCodes.INITIAL_WINDOW_SIZE: 2**30})
    conn.increment_flow_control_window(2**30)
    with (
        serve(app, mode=mode, timeouts=ServerTimeouts(write=1)) as srv,
        socket.create_connection(("127.0.0.1", int(srv.url().rsplit(":", 1)[1]))) as s,
    ):
        for path in ("/patient", "/short"):
            sid = conn.get_next_available_stream_id()
            head = [(":method", "GET"), (":scheme", "http"), (":authority", "x"), (":path", path)]
            conn.send_headers(sid, head, end_stream=True)
        s.sendall(conn.data_to_send())  # and never read
        deadline = time.monotonic() + 20
        while len(failed) < 2 and time.monotonic() < deadline:
            time.sleep(0.05)
    assert 0.9 < failed["/short"] < 4.5
    assert failed["/patient"] > 5.5


@FORMS
def test_http2_head_behind_a_stalled_connection_times_out_in_prepare(serve, sync, mode) -> None:
    """A stalled header write times out in prepare() while the longer response remains open."""
    import h2.config
    import h2.connection
    import h2.settings

    app = Application()
    prepared = threading.Event()
    ended: queue.Queue[tuple[str, str, float]] = queue.Queue()  # path, what failed, seconds since the start

    async def stream_async(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse()
        step, start = "prepare", time.monotonic()
        try:
            await resp.prepare(request)
            step = "write"
            prepared.set()
            while True:
                await resp.write(CHUNK)
        except ConnectionClosedError:
            ended.put((request.path, step, time.monotonic() - start))
            raise

    def stream_sync(request: SyncRequest) -> StreamResponse:
        resp = SyncStreamResponse()
        step, start = "prepare", time.monotonic()
        try:
            resp.prepare(request)
            step = "write"
            prepared.set()
            while True:
                resp.write(CHUNK)
        except ConnectionClosedError:
            ended.put((request.path, step, time.monotonic() - start))
            raise

    stream = stream_sync if sync else stream_async
    app.get("/patient", write_timeout=LONG)(stream)
    app.get("/short")(stream)
    conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=True))
    conn.initiate_connection()
    conn.update_settings({h2.settings.SettingCodes.INITIAL_WINDOW_SIZE: 2**30})
    conn.increment_flow_control_window(2**30)

    def get(path: str) -> None:
        head = [(":method", "GET"), (":scheme", "http"), (":authority", "x"), (":path", path)]
        conn.send_headers(conn.get_next_available_stream_id(), head, end_stream=True)
        s.sendall(conn.data_to_send())  # defer reads until the short responses have timed out

    with serve(app, mode=mode, timeouts=ServerTimeouts(write=1)) as srv:
        with socket.socket() as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)  # a fixed size: the system doesn't enlarge it
            s.connect(("127.0.0.1", int(srv.url().rsplit(":", 1)[1])))
            get("/patient")
            assert prepared.wait(5)
            get("/short")
            assert ended.get(timeout=10)[0] == "/short"
            # The socket is full now, so a head must stall in prepare(). The system may still make room for one
            # afterwards (macOS enlarges the send buffer): that response fills it again, and times out in write().
            for _ in range(4):
                get("/short")
                path, step, took = ended.get(timeout=10)
                assert path == "/short"
                assert 0.9 < took < 4.5
                if step == "prepare":
                    break
            assert step == "prepare"
            # Read past the socket buffers to verify that the patient response is still making progress.
            left = SIZE
            s.settimeout(5)
            while left > 0:
                data = s.recv(len(CHUNK))
                assert data, "the connection was closed"
                left -= len(data)
            assert ended.empty()
        path, step, _ = ended.get(timeout=5)
        assert (path, step) == ("/patient", "write")  # the client disconnected
