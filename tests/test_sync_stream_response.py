"""Manual response streaming in both forms: ``StreamResponse`` in ``async def`` handlers and
``SyncStreamResponse`` in plain ``def`` handlers, with the same methods (``prepare()`` /
``write()`` / ``write_eof()``), awaited or blocking.

Each scenario is written once per form and runs through an async handler and a sync one, in
both execution modes and with or without middlewares, so the two forms stay identical.
"""

from __future__ import annotations

import asyncio
import logging
import socket
import threading
import time
from collections.abc import Awaitable, Callable

import h2.config
import h2.connection
import h2.events
import h2.settings
import pytest
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion
from wirehawk.exceptions import ConnectionClosedError, WirehawkError
from wirehawk.web import (
    AccessLogConfig,
    Application,
    AsyncRequest,
    AsyncStreamResponse,
    ExecutionMode,
    Request,
    Response,
    StreamResponse,
    SyncRequest,
    SyncStreamResponse,
)

PARTIAL = b"x" * 10
DECLARED = 1000
BIG = 4 * 1024 * 1024  # far above every socket buffer and flow-control window
CHUNK = 64 * 1024

#: (handler form, execution mode, with a passthrough middleware)
CASES = [
    ("async", ExecutionMode.AUTO, False),
    ("async", ExecutionMode.AUTO, True),
    ("sync", ExecutionMode.AUTO, False),
    ("sync", ExecutionMode.AUTO, True),  # the sync view of an async request (executor)
    ("sync", ExecutionMode.THREADED, False),
    ("sync", ExecutionMode.THREADED, True),
]
IDS = ["async", "async-mw", "sync", "sync-mw", "sync-threaded", "sync-threaded-mw"]
KINDS = [("async", ExecutionMode.AUTO), ("sync", ExecutionMode.AUTO), ("sync", ExecutionMode.THREADED)]
KIND_IDS = ["async", "sync", "sync-threaded"]


class Seen:
    """What the hooks and handlers saw (worker threads and the loop write here)."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.hooks: list[tuple[str, str]] = []  # (hook kind, path)
        self.errors: list[str] = []

    def add_hook(self, kind: str, path: str) -> None:
        with self.lock:
            self.hooks.append((kind, path))

    def add_error(self, text: str) -> None:
        with self.lock:
            self.errors.append(text)


# ------------------------------------------------------------------ the scenarios, once per form
async def async_handler(request: AsyncRequest) -> StreamResponse | None:
    seen: Seen = request.app.state["seen"]
    case = request.match_info["case"]
    if case == "chunked":
        resp = AsyncStreamResponse(content_type="text/plain")
        await resp.prepare(request)
        await resp.write(b"ab")
        await resp.write("cd")
        await resp.write_eof()
        return resp
    if case == "length":
        resp = AsyncStreamResponse(headers={"Content-Length": "6"})
        await resp.prepare(request)
        await resp.write(b"abc")
        await resp.write(b"def")
        await resp.write_eof()
        return resp
    if case == "trailers":
        resp = AsyncStreamResponse(headers={"Trailer": "X-Checksum"})
        await resp.prepare(request)
        await resp.write(b"data")
        await resp.write_eof(trailers={"X-Checksum": "abc"})
        return resp
    if case == "unfinished":  # returned unfinished: the dispatcher writes content= and finishes it
        resp = AsyncStreamResponse(content=[b"-", "tail"])
        await resp.prepare(request)
        await resp.write(b"head")
        return resp
    if case == "repeat":
        resp = AsyncStreamResponse()
        errors = []
        for op in (resp.write(b"x"), resp.write_eof()):
            try:
                await op
            except RuntimeError as exc:
                errors.append(str(exc))
        assert not resp.prepared
        await resp.prepare(request)
        await resp.prepare(request)  # a second call does nothing
        assert resp.prepared
        await resp.write("")  # empty writes are skipped
        await resp.write("|".join(errors))
        await resp.write_eof()
        await resp.write_eof()  # idempotent
        try:
            await resp.write(b"late")
        except RuntimeError as exc:
            seen.add_error(str(exc))
        return resp
    if case == "late-error":
        resp = AsyncStreamResponse(headers={"Content-Length": str(DECLARED)})
        await resp.prepare(request)
        await resp.write(PARTIAL)
        raise RuntimeError("failed after prepare")
    if case == "abort-mid":
        resp = AsyncStreamResponse(headers={"Content-Length": str(DECLARED)})
        await resp.prepare(request)
        await resp.write(PARTIAL)
        request.abort()
        return resp  # ignored: never finished
    if case == "abort-before":
        request.abort()
        try:
            await AsyncStreamResponse().prepare(request)
        except ConnectionClosedError:
            seen.add_error("closed")
        return None
    if case == "abort-late":
        resp = AsyncStreamResponse(headers={"Content-Length": "2"})
        await resp.prepare(request)
        await resp.write(b"ok")
        await resp.write_eof()
        request.abort()  # the response is complete: nothing to drop
        assert not request.aborted
        return resp
    if case == "wrong-form":
        try:
            SyncStreamResponse().prepare(request)  # type: ignore[arg-type]
        except TypeError as exc:
            return Response(text=str(exc))
        return Response(text="unexpected")
    if case == "big":
        resp = AsyncStreamResponse(headers={"Content-Length": str(BIG)})
        await resp.prepare(request)
        for _ in range(BIG // CHUNK):
            await resp.write(b"b" * CHUNK)
        await resp.write_eof()
        return resp
    if case == "other-class":
        return SyncStreamResponse(content=[b"other", "-class"])
    return Response(text="ok")


def sync_handler(request: SyncRequest) -> StreamResponse | None:
    seen: Seen = request.app.state["seen"]
    case = request.match_info["case"]
    if case == "chunked":
        resp = SyncStreamResponse(content_type="text/plain")
        resp.prepare(request)
        resp.write(b"ab")
        resp.write("cd")
        resp.write_eof()
        return resp
    if case == "length":
        resp = SyncStreamResponse(headers={"Content-Length": "6"})
        resp.prepare(request)
        resp.write(b"abc")
        resp.write(b"def")
        resp.write_eof()
        return resp
    if case == "trailers":
        resp = SyncStreamResponse(headers={"Trailer": "X-Checksum"})
        resp.prepare(request)
        resp.write(b"data")
        resp.write_eof(trailers={"X-Checksum": "abc"})
        return resp
    if case == "unfinished":
        resp = SyncStreamResponse(content=[b"-", "tail"])
        resp.prepare(request)
        resp.write(b"head")
        return resp
    if case == "repeat":
        resp = SyncStreamResponse()
        errors = []
        for op in (lambda: resp.write(b"x"), resp.write_eof):
            try:
                op()
            except RuntimeError as exc:
                errors.append(str(exc))
        assert not resp.prepared
        resp.prepare(request)
        resp.prepare(request)
        assert resp.prepared
        resp.write("")
        resp.write("|".join(errors))
        resp.write_eof()
        resp.write_eof()
        try:
            resp.write(b"late")
        except RuntimeError as exc:
            seen.add_error(str(exc))
        return resp
    if case == "late-error":
        resp = SyncStreamResponse(headers={"Content-Length": str(DECLARED)})
        resp.prepare(request)
        resp.write(PARTIAL)
        raise RuntimeError("failed after prepare")
    if case == "abort-mid":
        resp = SyncStreamResponse(headers={"Content-Length": str(DECLARED)})
        resp.prepare(request)
        resp.write(PARTIAL)
        request.abort()
        return resp
    if case == "abort-before":
        request.abort()
        try:
            SyncStreamResponse().prepare(request)
        except ConnectionClosedError:
            seen.add_error("closed")
        return None
    if case == "abort-late":
        resp = SyncStreamResponse(headers={"Content-Length": "2"})
        resp.prepare(request)
        resp.write(b"ok")
        resp.write_eof()
        request.abort()
        assert not request.aborted
        return resp
    if case == "wrong-form":
        try:
            asyncio.run(AsyncStreamResponse().prepare(request))  # type: ignore[arg-type]
        except TypeError as exc:
            return Response(text=str(exc))
        return Response(text="unexpected")
    if case == "big":
        resp = SyncStreamResponse(headers={"Content-Length": str(BIG)})
        resp.prepare(request)
        for _ in range(BIG // CHUNK):
            resp.write(b"b" * CHUNK)
        resp.write_eof()
        return resp
    if case == "other-class":  # an unprepared response of the other form: the server sends content=
        return StreamResponse(content=[b"other", "-class"])
    return Response(text="ok")


def make_app(kind: str, mode: ExecutionMode, middleware: bool) -> tuple[Application, Seen]:
    async def async_mw(request: AsyncRequest, handler: Callable[[AsyncRequest], Awaitable[object]]) -> object:
        return await handler(request)

    def sync_mw(request: SyncRequest, handler: Callable[[SyncRequest], object]) -> object:
        return handler(request)

    app = Application()
    if middleware:
        app.middlewares.append(sync_mw if mode is ExecutionMode.THREADED else async_mw)
    seen = Seen()
    app.state["seen"] = seen

    def sync_hook(request: Request, response: StreamResponse) -> None:
        assert not response.prepared
        seen.add_hook("sync", request.path)
        response.headers["X-Sync-Hook"] = type(request).__name__

    async def async_hook(request: Request, response: StreamResponse) -> None:
        seen.add_hook("async", request.path)
        response.headers["X-Async-Hook"] = "1"

    app.on_response_prepare += [sync_hook, async_hook]
    app.get("/{case}")(async_handler if kind == "async" else sync_handler)
    return app, seen


# ------------------------------------------------------------------ helpers
def http1(port: int, path: str, *, close: bool = True) -> tuple[str, bytes]:
    """How the connection ended and everything the server sent."""
    conn = "Connection: close\r\n" if close else ""
    with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: x\r\nTE: trailers\r\n{conn}\r\n".encode())
        out = b""
        try:
            while d := s.recv(65536):
                out += d
        except ConnectionResetError:
            return "reset", out
    return "closed", out


def dechunk(body: bytes) -> tuple[bytes, bytes]:
    """The data and the trailer section of a complete chunked body (asserts it is complete)."""
    data = b""
    while True:
        size_line, _, body = body.partition(b"\r\n")
        size = int(size_line, 16)
        if size == 0:
            assert body.endswith(b"\r\n"), body
            return data, body[:-2]
        data += body[:size]
        assert body[size : size + 2] == b"\r\n"
        body = body[size + 2 :]


def access_lines(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.name == "wirehawk.access"]


def wait_for(cond: Callable[[], bool], timeout: float = 10) -> None:
    deadline = time.monotonic() + timeout
    while not cond() and time.monotonic() < deadline:
        time.sleep(0.01)


# ------------------------------------------------------------------ HTTP/1.1, every scenario
@pytest.mark.parametrize(("kind", "mode", "middleware"), CASES, ids=IDS)
def test_manual_streaming_scenarios(serve, caplog, kind, mode, middleware):
    app, seen = make_app(kind, mode, middleware)
    sync = kind == "sync"
    with caplog.at_level(logging.INFO), serve(app, mode=mode, access_log=AccessLogConfig(enabled=True)) as srv:
        port = srv.server.addresses[0].port

        _, out = http1(port, "/chunked")
        head, _, body = out.partition(b"\r\n\r\n")
        assert head.startswith(b"HTTP/1.1 200") and b"transfer-encoding: chunked" in head.lower()
        assert dechunk(body) == (b"abcd", b"")
        # The hooks ran before the head was sent, in the handler's own form.
        request_type = "SyncRequest" if sync else "AsyncRequest"
        assert f"x-sync-hook: {request_type}\r\n".lower().encode() in head.lower() + b"\r\n"
        assert b"x-async-hook: 1" in head.lower()

        _, out = http1(port, "/length")
        head, _, body = out.partition(b"\r\n\r\n")
        assert b"content-length: 6" in head.lower() and b"transfer-encoding" not in head.lower()
        assert body == b"abcdef"

        _, out = http1(port, "/trailers")
        head, _, body = out.partition(b"\r\n\r\n")
        assert dechunk(body) == (b"data", b"X-Checksum: abc\r\n")

        _, out = http1(port, "/unfinished")
        assert dechunk(out.partition(b"\r\n\r\n")[2]) == (b"head-tail", b"")

        _, out = http1(port, "/repeat")
        expected = "call prepare() before write()|call prepare() before write_eof()"  # the same in both forms
        assert dechunk(out.partition(b"\r\n\r\n")[2]) == (expected.encode(), b"")

        # An error after prepare: too late for an error page, the connection is dropped.
        _, out = http1(port, "/late-error", close=False)
        head, _, body = out.partition(b"\r\n\r\n")
        assert head.startswith(b"HTTP/1.1 200") and body == PARTIAL

        _, out = http1(port, "/abort-mid", close=False)
        head, _, body = out.partition(b"\r\n\r\n")
        assert head.startswith(b"HTTP/1.1 200") and body == PARTIAL

        assert http1(port, "/abort-before", close=False)[1] == b""

        _, out = http1(port, "/abort-late")
        assert out.startswith(b"HTTP/1.1 200") and out.endswith(b"\r\n\r\nok")

        _, out = http1(port, "/wrong-form")
        if sync:
            text = "AsyncStreamResponse.prepare() needs an AsyncRequest; use SyncStreamResponse in sync handlers"
        else:
            text = "SyncStreamResponse.prepare() needs a SyncRequest; use AsyncStreamResponse in async handlers"
        assert out.endswith(b"\r\n\r\n" + text.encode())

        # The other form's class works when it is only returned: the server sends content=.
        _, out = http1(port, "/other-class")
        assert dechunk(out.partition(b"\r\n\r\n")[2]) == (b"other-class", b"")

        wait_for(lambda: len(access_lines(caplog)) >= 11)

    started = ["/chunked", "/length", "/trailers", "/unfinished", "/repeat", "/late-error", "/abort-mid"]
    started += ["/abort-late", "/wrong-form", "/other-class"]
    # Every started response ran each hook exactly once; the aborted one before prepare none.
    assert sorted(seen.hooks) == sorted([(k, p) for p in started for k in ("sync", "async")])
    assert sorted(seen.errors) == ["closed", "response already finished"]
    lines = access_lines(caplog)
    for path in ("/late-error", "/abort-mid", "/abort-before"):
        assert any(f'"GET {path} HTTP/1.1" aborted ' in line for line in lines), (path, lines)
    for path in (
        "/chunked",
        "/length",
        "/trailers",
        "/unfinished",
        "/repeat",
        "/abort-late",
        "/wrong-form",
        "/other-class",
    ):
        assert any(f'"GET {path} HTTP/1.1" 200 ' in line for line in lines), (path, lines)
    errors = [r for r in caplog.records if r.levelno >= logging.ERROR]
    assert [r.getMessage() for r in errors] == ["Error handling GET /late-error"]


# ------------------------------------------------------------------ HTTP/1.1, HTTP/2 and HTTP/3
@pytest.mark.parametrize(("kind", "mode"), KINDS, ids=KIND_IDS)
async def test_manual_streaming_on_every_protocol(serve, pki, kind, mode):
    app, _ = make_app(kind, mode, False)
    with serve(app, tls=pki.server_tls(), http3=True, mode=mode) as srv:
        base = srv.url(host="localhost")
        for version, label in (
            (HTTPVersion.HTTP_1_1, "HTTP/1.1"),
            (HTTPVersion.HTTP_2, "HTTP/2"),
            (HTTPVersion.HTTP_3, "HTTP/3"),
        ):
            cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=True, http_version=version)
            async with AsyncClient(config=cfg) as c:
                r = await c.get(base + "/chunked")
                assert (r.http_version, r.content) == (label, b"abcd")
                r = await c.get(base + "/length")
                assert (r.headers["content-length"], r.content) == ("6", b"abcdef")
                assert (await c.get(base + "/unfinished")).content == b"head-tail"
                assert (await c.get(base + "/big")).content == b"b" * BIG
                for path in ("/late-error", "/abort-mid"):
                    async with c.stream("GET", base + path) as r:
                        assert r.status_code == 200
                        with pytest.raises(WirehawkError):
                            await r.read()
                assert (await c.get(base + "/ok")).text == "ok"


# ------------------------------------------------------------------ backpressure
@pytest.mark.parametrize(("kind", "mode"), KINDS, ids=KIND_IDS)
def test_slow_http1_reader_does_not_stall_the_server(serve, kind, mode):
    app, _ = make_app(kind, mode, False)
    with serve(app, mode=mode) as srv:
        port = srv.server.addresses[0].port
        with socket.socket() as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16 * 1024)
            s.settimeout(30)
            s.connect(("127.0.0.1", port))
            s.sendall(b"GET /big HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            time.sleep(0.5)  # not reading: the handler's writes wait for the socket
            # Other requests are answered meanwhile.
            assert http1(port, "/ok")[1].endswith(b"\r\n\r\nok")
            out = b""
            while d := s.recv(65536):
                out += d
                time.sleep(0.001)
        head, _, body = out.partition(b"\r\n\r\n")
        assert head.startswith(b"HTTP/1.1 200") and len(body) == BIG and body == b"b" * BIG


@pytest.mark.parametrize(("kind", "mode"), KINDS, ids=KIND_IDS)
def test_small_http2_window_does_not_deadlock(serve, kind, mode):
    app, _ = make_app(kind, mode, False)
    with serve(app, mode=mode) as srv:
        sock = socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=30)
        conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=True))
        conn.initiate_connection()
        conn.update_settings({h2.settings.SettingCodes.INITIAL_WINDOW_SIZE: 4096})
        sock.sendall(conn.data_to_send())
        received: dict[int, bytes] = {}
        ended: set[int] = set()

        def get(path: str) -> int:
            sid = conn.get_next_available_stream_id()
            headers = [(":method", "GET"), (":path", path), (":scheme", "http"), (":authority", "x")]
            conn.send_headers(sid, headers, end_stream=True)
            sock.sendall(conn.data_to_send())
            received[sid] = b""
            return sid

        def pump(until: Callable[[], bool], *, ack: bool) -> None:
            while not until():
                data = sock.recv(65536)
                assert data, "connection closed"
                for ev in conn.receive_data(data):
                    if isinstance(ev, h2.events.DataReceived):
                        received[ev.stream_id] += ev.data
                        if ack:
                            conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                    elif isinstance(ev, h2.events.StreamEnded):
                        ended.add(ev.stream_id)
                if out := conn.data_to_send():
                    sock.sendall(out)

        try:
            big = get("/big")
            # The window is used up without acknowledging it: the handler waits ...
            pump(lambda: len(received[big]) >= 4096, ack=False)
            time.sleep(0.3)
            assert len(received[big]) == 4096
            # ... while other streams on the connection are still answered.
            ok = get("/ok")
            pump(lambda: ok in ended, ack=False)
            assert received[ok] == b"ok"
            conn.acknowledge_received_data(4096, big)
            sock.sendall(conn.data_to_send())
            pump(lambda: big in ended, ack=True)
            assert received[big] == b"b" * BIG
        finally:
            sock.close()


# ------------------------------------------------------------------ a sync handler behind async middlewares
def test_sync_stream_behind_async_middleware_shares_the_exchange_state(serve, caplog):
    """The sync view's start, abort and completion are those of the async request around it."""
    observed: dict[str, tuple[bool, bool]] = {}

    async def mw(request: AsyncRequest, handler: Callable[[AsyncRequest], Awaitable[object]]) -> object:
        response = await handler(request)
        observed[request.path] = (request.aborted, isinstance(response, SyncStreamResponse) and response.prepared)
        if request.path == "/finished-then-abort":
            request.abort()  # the sync handler finished the response: nothing left to drop
        elif request.path == "/started-then-abort":
            request.abort()
        elif request.path == "/started-then-fail":
            raise RuntimeError("middleware failed after the handler started the response")
        return response  # /unfinished: the server finishes the sync stream on the loop

    def handler(request: SyncRequest) -> SyncStreamResponse:
        started = "started" in request.path
        resp = SyncStreamResponse(
            headers={"Content-Length": str(DECLARED)} if started else None,
            content=[b"-tail"] if request.path == "/unfinished" else None,
        )
        resp.prepare(request)
        resp.write(PARTIAL if started else b"sync")
        if request.path == "/finished-then-abort":
            resp.write_eof()
        if request.path == "/aborted":
            request.abort()
        return resp

    app = Application(middlewares=[mw])
    app.get("/{case}")(handler)
    with caplog.at_level(logging.INFO), serve(app, access_log=AccessLogConfig(enabled=True)) as srv:
        port = srv.server.addresses[0].port
        out = http1(port, "/finished-then-abort")[1]
        assert dechunk(out.partition(b"\r\n\r\n")[2]) == (b"sync", b"")
        for path in ("/started-then-abort", "/started-then-fail"):
            out = http1(port, path, close=False)[1]
            head, _, body = out.partition(b"\r\n\r\n")
            assert head.startswith(b"HTTP/1.1 200") and body == PARTIAL, path
        out = http1(port, "/unfinished")[1]
        assert dechunk(out.partition(b"\r\n\r\n")[2]) == (b"sync-tail", b"")
        out = http1(port, "/aborted", close=False)[1]
        assert out.partition(b"\r\n\r\n")[2] == b"4\r\nsync\r\n"  # never completed
        wait_for(lambda: len(access_lines(caplog)) >= 5)
    assert observed == {
        "/finished-then-abort": (False, True),
        "/started-then-abort": (False, True),
        "/started-then-fail": (False, True),
        "/unfinished": (False, True),
        "/aborted": (True, True),
    }
    lines = access_lines(caplog)
    assert any('"GET /finished-then-abort HTTP/1.1" 200 ' in line for line in lines)
    assert any('"GET /unfinished HTTP/1.1" 200 ' in line for line in lines)
    for path in ("/started-then-abort", "/started-then-fail", "/aborted"):
        assert any(f'"GET {path} HTTP/1.1" aborted ' in line for line in lines), (path, lines)
    errors = [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR]
    assert errors == ["Error handling GET /started-then-fail"]


# ------------------------------------------------------------------ a failed prepare hook
@pytest.mark.parametrize(("kind", "mode", "middleware"), CASES, ids=IDS)
def test_a_failed_prepare_hook_is_not_retried(serve, kind, mode, middleware):
    """A response whose hook failed is never sent, even if the handler catches the error and returns it.

    With a sync handler behind async middlewares the hook failed on the sync
    view and the server sends from the async request: both must see the failure.
    """
    calls: list[str] = []
    lock = threading.Lock()

    def hook(request: Request, response: StreamResponse) -> None:
        with lock:
            calls.append(type(request).__name__)
            n = len(calls)
        response.headers.add("X-Hook", str(n))
        if n == 1:
            raise RuntimeError("hook failed once")

    async def handler(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse()
        with pytest.raises(RuntimeError, match="hook failed once"):
            await resp.prepare(request)
        return resp

    def sync_handler(request: SyncRequest) -> SyncStreamResponse:
        resp = SyncStreamResponse()
        with pytest.raises(RuntimeError, match="hook failed once"):
            resp.prepare(request)
        return resp

    async def async_mw(request: AsyncRequest, handler: Callable[[AsyncRequest], Awaitable[object]]) -> object:
        return await handler(request)

    def sync_mw(request: SyncRequest, handler: Callable[[SyncRequest], object]) -> object:
        return handler(request)

    app = Application()
    if middleware:
        app.middlewares.append(sync_mw if mode is ExecutionMode.THREADED else async_mw)
    app.on_response_prepare.append(hook)
    app.get("/")(handler if kind == "async" else sync_handler)
    with serve(app, mode=mode) as srv:
        out = http1(srv.server.addresses[0].port, "/")[1]
    head = out.partition(b"\r\n\r\n")[0].lower()
    assert head.startswith(b"http/1.1 500")
    # Only the error page's own hook run reached the wire.
    assert [line for line in head.split(b"\r\n") if line.startswith(b"x-hook")] == [b"x-hook: 2"]
    assert len(calls) == 2
