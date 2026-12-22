"""request.abort(): drop an exchange without a response, on HTTP/1.1, HTTP/2 and HTTP/3."""

from __future__ import annotations

import asyncio
import logging
import socket
import ssl
import threading
import time
from collections.abc import Awaitable, Callable, Iterator
from pathlib import Path

import h2.config
import h2.connection
import h2.errors
import h2.events
import h2.settings
import pytest
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, SyncClient
from wirehawk.exceptions import ConnectionClosedError, WirehawkError
from wirehawk.web import (
    AccessLogConfig,
    Application,
    AsyncRequest,
    AsyncStreamResponse,
    AsyncView,
    ExecutionMode,
    HTTPForbidden,
    Request,
    Response,
    ServerTimeouts,
    StreamResponse,
    SyncRequest,
    SyncStreamResponse,
    SyncView,
    format_access_log,
)
from wirehawk.web.exceptions import HTTPRequestEntityTooLarge

PARTIAL = b"x" * 10
DECLARED = 1000


def async_app() -> Application:
    async def abort_mw(request: AsyncRequest, handler: Callable[[AsyncRequest], Awaitable[object]]) -> object:
        if request.path == "/mw":
            request.abort()
            return None
        if request.path == "/mw-after":
            await handler(request)  # the handler's response is replaced by an abort
            request.abort()
            return None
        return await handler(request)

    app = Application(middlewares=[abort_mw])

    @app.get("/before")
    async def before(request: AsyncRequest) -> None:
        request.abort()
        assert request.aborted

    @app.get("/mid")
    async def mid(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse(headers={"Content-Length": str(DECLARED)})
        await resp.prepare(request)
        await resp.write(PARTIAL)
        request.abort()
        request.abort()  # a second call does nothing
        return resp  # ignored: never finished

    @app.get("/raise")
    async def raise_after(request: AsyncRequest) -> Response:
        request.abort()
        raise HTTPForbidden()

    @app.get("/connection")
    async def connection(request: AsyncRequest) -> None:
        request.abort(connection=True)

    @app.get("/sync-before")
    def sync_before(request: SyncRequest) -> None:
        request.abort()

    @app.get("/sync-mid")
    def sync_mid(request: SyncRequest) -> StreamResponse:
        def body() -> Iterator[bytes]:
            yield PARTIAL
            request.abort()
            yield b"never sent"

        return StreamResponse(headers={"Content-Length": str(DECLARED)}, content=body())

    @app.get("/mw")
    async def mw_target(request: AsyncRequest) -> Response:
        raise AssertionError("not reached")

    @app.get("/mw-after")
    async def mw_after(request: AsyncRequest) -> Response:
        return Response(text="replaced")

    @app.get("/ok")
    async def ok(request: AsyncRequest) -> Response:
        return Response(text="ok")

    @app.get("/sync-ok")
    def sync_ok(request: SyncRequest) -> Response:
        return Response(text="ok")

    return app


def threaded_app() -> Application:
    def abort_mw(request: SyncRequest, handler: Callable[[SyncRequest], object]) -> object:
        if request.path == "/mw":
            request.abort()
            return None
        return handler(request)

    app = Application(middlewares=[abort_mw])
    app.get("/sync-before")(_sync_before)
    app.get("/sync-mid")(_sync_mid)
    app.get("/mw")(_sync_ok)
    app.get("/sync-ok")(_sync_ok)
    return app


def _sync_before(request: SyncRequest) -> None:
    request.abort()


def _sync_mid(request: SyncRequest) -> StreamResponse:
    def body() -> Iterator[bytes]:
        yield PARTIAL
        request.abort()
        yield b"never sent"

    return StreamResponse(headers={"Content-Length": str(DECLARED)}, content=body())


def _sync_ok(request: SyncRequest) -> Response:
    return Response(text="ok")


def http1_get(port: int, path: str) -> bytes:
    """Everything the server sends for one request, until it closes the connection."""
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        out = b""
        try:
            while d := s.recv(65536):
                out += d
        except ConnectionResetError:
            pass
        return out


def http1_ok(port: int, path: str) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())
        out = b""
        while d := s.recv(65536):
            out += d
        return out


# ------------------------------------------------------------------ HTTP/1.1
@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
@pytest.mark.parametrize("custom", [False, True])
def test_http1_abort_closes_the_connection(serve, caplog, mode, custom):
    seen = []

    def formatter(request, response, duration):
        if request.path != "/sync-ok":
            seen.append((request.path, response, request.aborted))
        return format_access_log(request, response, duration)

    cfg = AccessLogConfig(enabled=True, formatter=formatter if custom else None)
    app = async_app() if mode is ExecutionMode.AUTO else threaded_app()
    paths = ["/sync-before", "/sync-mid", "/mw"]
    if mode is ExecutionMode.AUTO:
        paths += ["/before", "/mid", "/raise", "/connection", "/mw-after"]
    with caplog.at_level(logging.INFO), serve(app, mode=mode, access_log=cfg) as srv:
        port = srv.server.addresses[0].port
        for path in paths:
            out = http1_get(port, path)  # returns: the server closed the keep-alive connection
            if path.endswith("mid"):
                head, _, body = out.partition(b"\r\n\r\n")
                assert head.startswith(b"HTTP/1.1 200") and b"content-length: 1000" in head.lower(), path
                assert body == PARTIAL, path  # cut short of Content-Length
            else:
                assert out == b"", (path, out)
        assert http1_ok(port, "/sync-ok").endswith(b"\r\n\r\nok")
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and len(access_lines(caplog)) < len(paths) + 1:
            time.sleep(0.01)
    if custom:
        assert sorted(seen) == [(path, None, True) for path in sorted(paths)]
    lines = access_lines(caplog)
    for path in paths:
        assert any(f'"GET {path} HTTP/1.1" aborted ' in line for line in lines), (path, lines)
    assert any('"GET /sync-ok HTTP/1.1" 200 ' in line for line in lines)
    # Nothing in the error log: the dropped exchanges are not handler failures.
    assert [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING] == []


def _abort_in_view(request: Request) -> Response:
    request.abort()
    if request.path == "/forbidden":
        raise HTTPForbidden()
    if request.path == "/bug":
        raise RuntimeError("view failed after abort")
    return Response(text="ignored")


class _AbortingSyncView(SyncView):
    def get(self) -> StreamResponse:
        if self.request.path == "/mid":
            return _sync_mid(self.request)
        if self.request.path == "/late":
            response = SyncStreamResponse(headers={"Content-Length": "2"})
            response.prepare(self.request)
            response.write(b"ok")
            response.write_eof()
            self.request.abort()
            return response
        return _abort_in_view(self.request)


class _AbortingView(AsyncView):
    async def get(self) -> StreamResponse:
        if self.request.path == "/mid":
            response = AsyncStreamResponse(headers={"Content-Length": str(DECLARED)})
            await response.prepare(self.request)
            await response.write(PARTIAL)
            self.request.abort()
            return response
        if self.request.path == "/late":
            response = AsyncStreamResponse(headers={"Content-Length": "2"})
            await response.prepare(self.request)
            await response.write(b"ok")
            await response.write_eof()
            self.request.abort()
            return response
        return _abort_in_view(self.request)


@pytest.mark.parametrize("middleware", [False, True], ids=["direct", "middleware"])
@pytest.mark.parametrize(
    ("view", "mode"),
    [
        (_AbortingView, ExecutionMode.AUTO),
        (_AbortingSyncView, ExecutionMode.AUTO),
        (_AbortingSyncView, ExecutionMode.THREADED),
    ],
    ids=["async", "sync-auto", "sync-threaded"],
)
def test_view_abort(serve, caplog, view, mode, middleware):
    async def async_mw(request: AsyncRequest, handler: Callable[[AsyncRequest], Awaitable[object]]) -> object:
        return await handler(request)

    def sync_mw(request: SyncRequest, handler: Callable[[SyncRequest], object]) -> object:
        return handler(request)

    app = Application()
    if middleware:
        app.middlewares.append(sync_mw if mode is ExecutionMode.THREADED else async_mw)
    prepared: list[str] = []

    def hook(request: Request, response: StreamResponse) -> None:
        prepared.append(request.path)

    app.on_response_prepare.append(hook)
    app.add_view("/{case}", view)
    seen: list[tuple[str, bool, bool]] = []

    def formatter(request: Request, response: StreamResponse | None, duration: float) -> str:
        seen.append((request.path, response is None, request.aborted))
        return format_access_log(request, response, duration)

    cfg = AccessLogConfig(enabled=True, formatter=formatter)
    aborted = ["/before", "/forbidden", "/bug", "/mid"]
    expected = [(path, True, True) for path in aborted]
    with caplog.at_level(logging.INFO), serve(app, mode=mode, access_log=cfg) as srv:
        port = srv.server.addresses[0].port
        for path in aborted:
            out = http1_get(port, path)
            if path == "/mid":
                head, _, body = out.partition(b"\r\n\r\n")
                assert head.startswith(b"HTTP/1.1 200")
                assert f"content-length: {DECLARED}".encode() in head.lower()
                assert body == PARTIAL
            else:
                assert out == b"", path
        out = http1_ok(port, "/late")
        assert out.startswith(b"HTTP/1.1 200") and out.endswith(b"\r\n\r\nok")
        expected.append(("/late", False, False))

    # Only streams whose headers were sent reached the hook, exactly once each.
    assert prepared == ["/mid", "/late"]

    assert sorted(seen) == sorted(expected)
    lines = access_lines(caplog)
    assert len(lines) == len(expected)
    for path in aborted:
        assert any(f'"GET {path} HTTP/1.1" aborted ' in line for line in lines)
    assert any('"GET /late HTTP/1.1" 200 ' in line for line in lines)
    errors = [r for r in caplog.records if r.levelno >= logging.ERROR]
    assert [r.getMessage() for r in errors] == ["Error handling GET /{case}"]
    assert errors[0].exc_info and isinstance(errors[0].exc_info[1], RuntimeError)


@pytest.mark.parametrize(
    ("sync", "mode"), [(False, ExecutionMode.AUTO), (True, ExecutionMode.AUTO), (True, ExecutionMode.THREADED)]
)
def test_rejected_error_page_is_logged_as_aborted(serve, caplog, sync, mode):
    app = Application()

    def reject(request: Request, response: StreamResponse) -> None:
        raise RuntimeError(f"refused {response.status}")

    async def forbidden(request: AsyncRequest) -> Response:
        raise HTTPForbidden()

    def sync_forbidden(request: SyncRequest) -> Response:
        raise HTTPForbidden()

    app.get("/")(sync_forbidden if sync else forbidden)
    app.on_response_prepare.append(reject)
    with caplog.at_level(logging.INFO), serve(app, mode=mode, access_log=AccessLogConfig(enabled=True)) as srv:
        assert http1_get(srv.server.addresses[0].port, "/") == b""
    errors = [r for r in caplog.records if r.levelno >= logging.ERROR]
    assert [str(r.exc_info[1]) for r in errors if r.exc_info] == ["refused 403", "refused 500"]
    assert "on_response_prepare hook failed on the error response" in errors[-1].getMessage()
    assert any('"GET / HTTP/1.1" aborted ' in line for line in access_lines(caplog))


@pytest.mark.parametrize("how", ["send", "prepare"])
@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
def test_manual_send_after_abort_skips_prepare_hook(serve, caplog, mode, how):
    app = Application()
    prepared: list[str] = []

    def hook(request: Request, response: StreamResponse) -> None:
        prepared.append(request.path)

    async def send(request: AsyncRequest) -> None:
        request.abort()
        await AsyncStreamResponse().prepare(request)

    def sync_send(request: SyncRequest) -> None:
        request.abort()
        if how == "send":
            Response()._send_sync(request)  # the server's own send path
        else:
            SyncStreamResponse().prepare(request)

    app.on_response_prepare.append(hook)
    app.get("/")(send if mode is ExecutionMode.AUTO and how == "send" else sync_send)
    with caplog.at_level(logging.INFO), serve(app, mode=mode, access_log=AccessLogConfig(enabled=True)) as srv:
        assert http1_get(srv.server.addresses[0].port, "/") == b""
    assert prepared == []
    assert any('"GET / HTTP/1.1" aborted ' in line for line in access_lines(caplog))
    # The refused send fails as closed (a debug line), not as a handler bug.
    assert [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR] == []


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
def test_abort_instead_of_answering_an_oversized_body(serve, caplog, mode):
    app = Application()

    async def upload(request: AsyncRequest) -> None:
        try:
            await request.content.read()
        except HTTPRequestEntityTooLarge:
            request.abort()
            raise

    def upload_sync(request: SyncRequest) -> None:
        try:
            request.content.read()
        except HTTPRequestEntityTooLarge:
            request.abort()
            raise

    app.post("/", max_body_size=1)(upload if mode is ExecutionMode.AUTO else upload_sync)
    with caplog.at_level(logging.INFO), serve(app, mode=mode, access_log=AccessLogConfig(enabled=True)) as srv:
        with SyncClient(config=ClientConfig(trust_env=False)) as client:
            with pytest.raises(ConnectionClosedError):
                client.post(srv.url() + "/", content=b"ab")
    assert any('"POST / HTTP/1.1" aborted ' in line for line in access_lines(caplog))


def post_oversized_raw(port: int, path: str, size: int = 5000) -> tuple[str, bytes]:
    """POST an oversized body on a raw socket; return how the connection ended and what arrived."""
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(b"POST %s HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n" % (path.encode(), size) + b"y" * size)
        out = b""
        try:
            while data := sock.recv(65536):
                out += data
        except ConnectionResetError:
            return "reset", out
        except TimeoutError:
            return "hang", out
        return "closed", out


@pytest.mark.parametrize("middleware", [False, True])
@pytest.mark.parametrize("how", ["bug", "abort"])
@pytest.mark.parametrize("handler", ["async", "sync", "sync-manual"])
@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
def test_rejected_body_after_the_response_started_drops_the_connection(serve, caplog, mode, handler, how, middleware):
    # Regression: once a response has started, no 413 can be sent any more, so an
    # abort (explicit, or the dispatcher's after an error) must drop the
    # exchange instead of hanging the connection or completing a truncated 200. With an
    # async middleware the sync handler's view must see the start on the async request.
    if mode is ExecutionMode.THREADED and handler == "async":
        pytest.skip("threaded mode runs sync handlers only")
    if mode is ExecutionMode.THREADED and middleware:
        pytest.skip("threaded mode takes SyncMiddleware, which shares the request")

    async def passthrough(request: AsyncRequest, handler: Callable[[AsyncRequest], Awaitable[object]]) -> object:
        return await handler(request)

    app = Application(middlewares=[passthrough] if middleware else [])

    async def upload(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        await resp.write(b"started\n")
        try:
            await request.content.read()
        except HTTPRequestEntityTooLarge:
            if how == "abort":
                request.abort()
                return resp
            raise RuntimeError("bug after 413") from None
        return resp

    def body(request: SyncRequest) -> Iterator[bytes]:
        yield b"started\n"
        try:
            request.content.read()
        except HTTPRequestEntityTooLarge:
            if how == "abort":
                request.abort()
                return
            raise RuntimeError("bug after 413") from None

    def upload_sync(request: SyncRequest) -> StreamResponse:
        return StreamResponse(content=body(request))

    def upload_sync_manual(request: SyncRequest) -> SyncStreamResponse:
        resp = SyncStreamResponse()
        resp.prepare(request)
        resp.write(b"started\n")
        try:
            request.content.read()
        except HTTPRequestEntityTooLarge:
            if how == "abort":
                request.abort()
                return resp
            raise RuntimeError("bug after 413") from None
        return resp

    handlers = {"async": upload, "sync": upload_sync, "sync-manual": upload_sync_manual}
    app.post("/", max_body_size=10)(handlers[handler])
    with caplog.at_level(logging.INFO), serve(app, mode=mode, access_log=AccessLogConfig(enabled=True)) as srv:
        end, out = post_oversized_raw(srv.server.addresses[0].port, "/")
    assert end in ("closed", "reset")
    assert not out.endswith(b"0\r\n\r\n")  # never reads as a complete chunked response
    assert any('"POST / HTTP/1.1" aborted ' in line for line in access_lines(caplog))


def access_lines(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.name == "wirehawk.access"]


# ------------------------------------------------------------------ HTTP/2
class H2Conn:
    """A raw h2c or TLS connection that records stream resets and GOAWAY."""

    def __init__(self, port: int, *, rcvbuf: int = 0, ca: Path | None = None) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if rcvbuf:  # before connecting: the advertised TCP window follows it
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        self.sock.settimeout(5)
        self.sock.connect(("127.0.0.1", port))
        if ca:
            ctx = ssl.create_default_context(cafile=str(ca))
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.set_alpn_protocols(["h2"])
            self.sock = ctx.wrap_socket(self.sock, server_hostname="localhost", suppress_ragged_eofs=False)
        self.conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=True))
        self.conn.initiate_connection()
        self.sock.sendall(self.conn.data_to_send())
        self.events: list[h2.events.Event] = []
        self.closed = False

    def get(self, path: str) -> int:
        sid = self.conn.get_next_available_stream_id()
        self.conn.send_headers(
            sid,
            [
                (":method", "GET"),
                (":path", path),
                (":scheme", "https" if isinstance(self.sock, ssl.SSLSocket) else "http"),
                (":authority", "x"),
            ],
            end_stream=True,
        )
        self.sock.sendall(self.conn.data_to_send())
        return sid

    def until(self, done: Callable[[], bool]) -> None:
        while not done():
            data = self.sock.recv(65536)
            if not data:
                self.closed = True
                return
            for ev in self.conn.receive_data(data):
                self.events.append(ev)
                if isinstance(ev, h2.events.DataReceived):
                    self.conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
            if out := self.conn.data_to_send():
                self.sock.sendall(out)

    def stream_events(self, sid: int) -> list[h2.events.Event]:
        return [e for e in self.events if getattr(e, "stream_id", None) == sid]

    def reset(self, sid: int) -> h2.events.StreamReset | None:
        return next((e for e in self.stream_events(sid) if isinstance(e, h2.events.StreamReset)), None)

    def ended(self, sid: int) -> bool:
        return any(isinstance(e, h2.events.StreamEnded) for e in self.stream_events(sid))

    def goaway(self) -> h2.events.ConnectionTerminated | None:
        return next((e for e in self.events if isinstance(e, h2.events.ConnectionTerminated)), None)

    def close(self) -> None:
        self.sock.close()


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
@pytest.mark.parametrize("streaming", [False, True])
def test_http2_unsent_headers(serve, mode, caplog, streaming):
    app = Application()
    headers = {"x-large": "a" * (128 * 1024)}
    failed = threading.Event()

    if mode is ExecutionMode.AUTO:

        @app.get("/large")
        async def large(request: AsyncRequest) -> Response | None:
            if not streaming:
                return Response(headers=headers, text="too large")
            try:
                await AsyncStreamResponse(headers=headers).prepare(request)
            except ConnectionClosedError:
                failed.set()
                raise
    else:

        @app.get("/large")
        def large_sync(request: SyncRequest) -> Response | None:
            if not streaming:
                return Response(headers=headers, text="too large")
            try:
                SyncStreamResponse(headers=headers).prepare(request)
            except ConnectionClosedError:
                failed.set()
                raise

    @app.get("/ok")
    def ok(request: SyncRequest) -> Response:
        return Response(text="ok")

    with caplog.at_level(logging.INFO), serve(app, mode=mode, access_log=AccessLogConfig(enabled=True)) as srv:
        c = H2Conn(srv.server.addresses[0].port)
        try:
            sid = c.get("/large")
            c.until(lambda: c.reset(sid) is not None or c.ended(sid))
            reset = c.reset(sid)
            assert reset and reset.error_code == h2.errors.ErrorCodes.INTERNAL_ERROR
            if streaming:
                assert failed.wait(2)
            # A plain response must be logged once its head is sent, even
            # when flow control prevents the server from sending its body.
            c.conn.update_settings({h2.settings.SettingCodes.INITIAL_WINDOW_SIZE: 0})
            other = c.get("/ok")
            c.until(lambda: any(isinstance(e, h2.events.ResponseReceived) for e in c.stream_events(other)))
            assert not c.ended(other)
            wait_for(lambda: len(access_lines(caplog)) >= 2)
            assert len(access_lines(caplog)) == 2
            assert any('"GET /large HTTP/2" aborted ' in line for line in access_lines(caplog))
            assert any('"GET /ok HTTP/2" 200 ' in line for line in access_lines(caplog))
            c.conn.increment_flow_control_window(2, stream_id=other)
            c.sock.sendall(c.conn.data_to_send())
            c.until(lambda: c.ended(other))
            assert c.ended(other)
        finally:
            c.close()
    assert len(access_lines(caplog)) == 2
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR]


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
def test_http2_logged_responses_release_worker(serve, mode):
    app = Application()
    body = bytes(4 * 1024 * 1024)
    started = threading.Event()
    remaining = 12

    @app.get("/large")
    def large(request: SyncRequest) -> Response:
        nonlocal remaining
        remaining -= 1  # one worker
        if remaining == 0:
            started.set()
        return Response(body=body)

    @app.get("/ok")
    def ok(request: SyncRequest) -> Response:
        return Response(text="ok")

    with serve(app, mode=mode, handler_threads=1, access_log=AccessLogConfig(enabled=True)) as srv:
        port = srv.server.addresses[0].port
        slow = H2Conn(port, rcvbuf=4096)
        try:
            slow.conn.update_settings({h2.settings.SettingCodes.INITIAL_WINDOW_SIZE: 2**31 - 1})
            slow.conn.increment_flow_control_window(2**30)
            for _ in range(remaining):
                slow.get("/large")
            assert started.wait(2)
            # The first connection never reads. Later HEADERS queue behind a stalled write.
            other = H2Conn(port)
            try:
                other.sock.settimeout(2)
                sid = other.get("/ok")
                other.until(lambda: other.ended(sid))
                assert other.ended(sid)
            finally:
                other.close()
        finally:
            slow.close()


@pytest.mark.parametrize("form", ["async", "sync", "threaded"])
@pytest.mark.parametrize("disconnect", [False, True])
def test_http2_cancel_before_logged_response(serve, caplog, form, disconnect):
    app = Application()
    started = threading.Event()
    release = threading.Event()

    async def async_handler(request: AsyncRequest) -> Response:
        started.set()
        assert await asyncio.to_thread(release.wait, 5)
        return Response(text="late")

    def sync_handler(request: SyncRequest) -> Response:
        started.set()
        assert release.wait(5)
        return Response(text="late")

    app.get("/")(async_handler if form == "async" else sync_handler)
    mode = ExecutionMode.THREADED if form == "threaded" else ExecutionMode.AUTO
    with caplog.at_level(logging.INFO), serve(app, mode=mode, access_log=AccessLogConfig(enabled=True)) as srv:
        c = H2Conn(srv.server.addresses[0].port)
        try:
            sid = c.get("/")
            assert started.wait(2)
            if disconnect:
                c.close()
                wait_for(lambda: srv.server.connection_count == 0, timeout=2)
                assert srv.server.connection_count == 0
            else:
                # The PING acknowledgement proves the server saw CANCEL.
                c.conn.reset_stream(sid, h2.errors.ErrorCodes.CANCEL)
                c.conn.ping(b"barrier!")
                c.sock.sendall(c.conn.data_to_send())
                c.until(lambda: any(isinstance(e, h2.events.PingAckReceived) for e in c.events))
                assert not c.closed
            release.set()
            wait_for(lambda: bool(access_lines(caplog)))
        finally:
            release.set()
            c.close()
    lines = access_lines(caplog)
    assert len(lines) == 1 and '"GET / HTTP/2" aborted ' in lines[0]
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR]


@pytest.mark.parametrize("tls", [False, True])
def test_http2_stop_ignores_idle_peer(serve, pki, tls):
    with serve(async_app(), tls=pki.server_tls() if tls else None) as srv:
        c = H2Conn(srv.server.addresses[0].port, ca=pki.ca if tls else None)
        try:
            sid = c.get("/ok")
            c.until(lambda: c.ended(sid))
            start = time.monotonic()
            srv.server.stop()
            elapsed = time.monotonic() - start
            c.until(lambda: c.closed)
            assert c.goaway() is not None and c.goaway().error_code == h2.errors.ErrorCodes.NO_ERROR
            assert elapsed < 1.0
        finally:
            c.close()


@pytest.mark.parametrize("limit", ["time", "bytes", "stop"])
def test_http2_tls_linger(serve, pki, limit):
    with serve(async_app(), tls=pki.server_tls()) as srv:
        c = H2Conn(srv.server.addresses[0].port, ca=pki.ca)
        try:
            sid = c.get("/ok")
            c.until(lambda: c.ended(sid))
            # A one-byte PING forces GOAWAY. Race the close with extra TLS
            # records except when measuring the exact raw TCP drain budget.
            bad_ping = b"\x00\x00\x01\x06" + bytes(6)
            extra = b"" if limit == "bytes" else unknown_frames(64 * 1024)
            c.sock.sendall(bad_ping + extra)
            c.until(lambda: c.closed)
            assert c.goaway() is not None
            # close_notify must be followed by FIN without waiting for our alert.
            with socket.socket(fileno=c.sock.detach()) as raw:
                raw.settimeout(1)
                assert raw.recv(1) == b""
                assert srv.server.connection_count == 1
                if limit == "stop":
                    start = time.monotonic()
                    srv.server.stop()
                    assert time.monotonic() - start < 1
                elif limit == "bytes":
                    # Send exactly the cap. Excess bytes can trigger a reset
                    # before sendall returns on systems with small send buffers.
                    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    start = time.monotonic()
                    raw.sendall(bytes(256 * 1024 - 1))
                    wait_for(lambda: srv.server.connection_count == 0, timeout=0.1)
                    assert srv.server.connection_count == 1
                    raw.sendall(b"x")
                wait_for(lambda: srv.server.connection_count == 0, timeout=4 if limit == "time" else 1)
                assert srv.server.connection_count == 0
                if limit == "bytes":
                    assert time.monotonic() - start < 1.5
        finally:
            c.close()


def test_http2_abort_resets_only_the_stream(serve, caplog):
    with caplog.at_level(logging.INFO), serve(async_app(), access_log=AccessLogConfig(enabled=True)) as srv:
        c = H2Conn(srv.server.addresses[0].port)
        try:
            for path in ("/before", "/mid", "/sync-before", "/sync-mid", "/mw", "/raise", "/mw-after"):
                sid = c.get(path)
                c.until(lambda sid=sid: c.reset(sid) is not None or c.ended(sid))
                reset = c.reset(sid)
                assert reset is not None and reset.error_code == h2.errors.ErrorCodes.INTERNAL_ERROR, path
                data = b"".join(e.data for e in c.stream_events(sid) if isinstance(e, h2.events.DataReceived))
                assert data == (PARTIAL if path.endswith("mid") else b""), path
            # The connection is still usable.
            sid = c.get("/ok")
            c.until(lambda: c.ended(sid))
            assert b"".join(e.data for e in c.stream_events(sid) if isinstance(e, h2.events.DataReceived)) == b"ok"
            assert c.goaway() is None and not c.closed
        finally:
            c.close()
        # connection=True: the whole connection goes (GOAWAY, then close).
        c = H2Conn(srv.server.addresses[0].port)
        try:
            sid = c.get("/connection")
            c.until(lambda: c.closed)
            goaway = c.goaway()
            assert goaway is not None and goaway.error_code == h2.errors.ErrorCodes.INTERNAL_ERROR
            assert not c.ended(sid)
        finally:
            c.close()
    lines = access_lines(caplog)
    assert any('"GET /mid HTTP/2" aborted ' in line for line in lines), lines
    assert [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING] == []


# ------------------------------------------------------------------ HTTP/3
async def test_http3_abort_resets_the_stream(serve, pki):
    cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=True, http_version=HTTPVersion.HTTP_3)
    with serve(async_app(), tls=pki.server_tls(), http3=True) as srv:
        base = srv.url(host="localhost")
        async with AsyncClient(config=cfg) as c:
            assert (await c.get(base + "/ok")).text == "ok"
            for path in ("/before", "/sync-before", "/mw"):
                with pytest.raises(WirehawkError):
                    await c.get(base + path)
            async with c.stream("GET", base + "/mid") as r:
                assert r.status_code == 200
                with pytest.raises(WirehawkError):
                    await r.read()
            r = await c.get(base + "/ok")
            assert r.text == "ok" and r.http_version == "HTTP/3"
            with pytest.raises(WirehawkError):
                await c.get(base + "/connection")
            r = await c.get(base + "/ok")  # a new connection
            assert r.text == "ok"


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
def test_a_bug_after_abort_is_logged_but_nothing_is_sent(serve, caplog, mode):
    app = Application()

    @app.get("/bug")
    def bug(request: SyncRequest) -> Response:
        request.abort()
        raise RuntimeError("bug after abort")

    paths = ["/bug"]
    if mode is ExecutionMode.AUTO:  # threaded mode has no async handlers

        @app.get("/abug")
        async def abug(request: AsyncRequest) -> Response:
            request.abort()
            raise RuntimeError("bug after abort")

        paths.append("/abug")
    with caplog.at_level(logging.INFO), serve(app, mode=mode) as srv:
        for path in paths:
            assert http1_get(srv.server.addresses[0].port, path) == b""
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and len(errors(caplog)) < len(paths):
            time.sleep(0.01)
    assert sorted(errors(caplog)) == sorted(f"Error handling GET {p}" for p in paths)


def errors(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR]


# ------------------------------------------------------------------ edge cases
def edge_app(seen: list[object]) -> Application:
    async def mw(request: AsyncRequest, handler: Callable[[AsyncRequest], Awaitable[object]]) -> object:
        if request.path == "/mw-then-sync":
            request.abort()
            return await handler(request)  # the sync handler still runs, and sees the abort
        return await handler(request)

    app = Application(middlewares=[mw])

    @app.get("/complete")
    async def complete(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse(headers={"Content-Length": "2"})
        await resp.prepare(request)
        await resp.write(b"ok")
        await resp.write_eof()
        request.abort(connection=request.query.get("connection") == "1")  # too late: does nothing
        seen.append(request.aborted)
        return resp

    @app.get("/mw-then-sync")
    def mw_then_sync(request: SyncRequest) -> Response:
        seen.append(request.aborted)
        return Response(text="ignored")

    @app.get("/http10")
    async def http10(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse()  # no Content-Length: HTTP/1.0 delimits the body by closing
        await resp.prepare(request)
        await resp.write(PARTIAL)
        request.abort()
        return resp

    @app.get("/foreign-thread")
    async def foreign_thread(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse(headers={"Content-Length": str(DECLARED)})
        await resp.prepare(request)
        await resp.write(PARTIAL)
        await asyncio.to_thread(request.abort)
        return resp

    @app.get("/racing")
    def racing(request: SyncRequest) -> None:
        barrier = threading.Barrier(8)

        def go(i: int) -> None:
            barrier.wait()
            request.abort(connection=i % 2 == 0)

        threads = [threading.Thread(target=go, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        seen.append(request.aborted)

    @app.get("/slow")
    async def slow(request: AsyncRequest) -> Response:
        await asyncio.sleep(0.3)
        return Response(text="late")

    @app.get("/connection")
    async def connection(request: AsyncRequest) -> None:
        request.abort(connection=True)

    @app.get("/endless")
    async def endless(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        chunk = b"z" * 65536
        while True:  # until the connection is gone (the write then fails)
            await resp.write(chunk)

    @app.get("/ok")
    async def ok(request: AsyncRequest) -> Response:
        return Response(text="ok")

    return app


def test_abort_after_the_response_completed_does_nothing(serve, caplog):
    seen: list[object] = []
    with caplog.at_level(logging.INFO), serve(edge_app(seen), access_log=AccessLogConfig(enabled=True)) as srv:
        port = srv.server.addresses[0].port
        # HTTP/1.1: the keep-alive connection stays usable.
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(b"GET /complete HTTP/1.1\r\nHost: x\r\n\r\n")
            out = b""
            while not out.endswith(b"\r\n\r\nok"):
                out += s.recv(65536)
            s.sendall(b"GET /ok HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            out = b""
            while d := s.recv(65536):
                out += d
            assert out.startswith(b"HTTP/1.1 200") and out.endswith(b"\r\n\r\nok")
        # HTTP/2, connection=True: no GOAWAY, the stream ended normally.
        c = H2Conn(port)
        try:
            sid = c.get("/complete?connection=1")
            c.until(lambda: c.ended(sid))
            sid2 = c.get("/ok")
            c.until(lambda: c.ended(sid2))
            assert c.reset(sid) is None and c.goaway() is None and not c.closed
        finally:
            c.close()
        wait_for(lambda: len(access_lines(caplog)) >= 4)
    assert seen == [False, False]
    lines = access_lines(caplog)
    assert sum('"GET /complete' in line and '" 200 ' in line for line in lines) == 2, lines


def test_http10_close_delimited_abort_resets_the_connection(serve):
    with serve(edge_app([])) as srv:
        with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=5) as s:
            s.sendall(b"GET /http10 HTTP/1.0\r\n\r\n")
            out = b""
            with pytest.raises(ConnectionResetError):  # never a clean end: that would read as complete
                while d := s.recv(65536):
                    out += d
            assert PARTIAL.startswith(out.partition(b"\r\n\r\n")[2]) or out == b""


def test_sync_handler_sees_an_abort_by_async_middleware(serve):
    seen: list[object] = []
    with serve(edge_app(seen)) as srv:
        assert http1_get(srv.server.addresses[0].port, "/mw-then-sync") == b""
    assert seen == [True]


def test_abort_from_a_foreign_thread_and_concurrent_aborts(serve):
    seen: list[object] = []
    with serve(edge_app(seen)) as srv:
        port = srv.server.addresses[0].port
        head, _, body = http1_get(port, "/foreign-thread").partition(b"\r\n\r\n")
        assert head.startswith(b"HTTP/1.1 200") and body == PARTIAL
        assert http1_get(port, "/racing") == b""
        c = H2Conn(port)
        try:
            sid = c.get("/racing")
            c.until(lambda: c.closed or c.reset(sid) is not None)
            assert not c.ended(sid)
        finally:
            c.close()
        assert http1_ok(port, "/ok").endswith(b"ok")
    assert seen == [True, True]


def test_http2_connection_abort_fails_the_other_streams(serve):
    with serve(edge_app([])) as srv:
        c = H2Conn(srv.server.addresses[0].port)
        try:
            slow = c.get("/slow")
            sid = c.get("/connection")
            c.until(lambda: c.closed)
            goaway = c.goaway()
            assert goaway is not None and goaway.error_code == h2.errors.ErrorCodes.INTERNAL_ERROR
            assert not c.ended(slow) and not c.ended(sid)
        finally:
            c.close()
        time.sleep(0.4)  # the slow handler finishes against a closed connection
        assert http1_ok(srv.server.addresses[0].port, "/ok").endswith(b"ok")


def wait_for(cond: Callable[[], bool], timeout: float = 5) -> None:
    deadline = time.monotonic() + timeout
    while not cond() and time.monotonic() < deadline:
        time.sleep(0.01)


def unknown_frames(total: int) -> bytes:
    """HTTP/2 frames of an unknown type: a peer must ignore them (RFC 9113 4.1)."""
    payload = b"\0" * 16384
    frame = len(payload).to_bytes(3, "big") + b"\xfa\x00" + b"\0\0\0\0" + payload
    return frame * (total // len(frame) + 1)


def test_http2_connection_abort_with_unread_input_still_delivers_goaway(serve):
    """Closing with unread input sends a RST, which may discard the GOAWAY at the client (macOS).

    The server's response writes are held up (the client does not read), so
    the GOAWAY goes out late, after the client sent more bytes than the
    server reads once it is terminating. The connection must still end with
    the GOAWAY and a clean FIN (lingering close), never with a reset.
    """
    with serve(edge_app([])) as srv:
        c = H2Conn(srv.server.addresses[0].port, rcvbuf=4096)
        try:
            c.conn.update_settings({h2.settings.SettingCodes.INITIAL_WINDOW_SIZE: 2**31 - 1})
            c.conn.increment_flow_control_window(2**30)
            c.sock.sendall(c.conn.data_to_send())
            c.get("/endless")
            time.sleep(0.3)  # the server's writes stall: the client is not reading
            sid = c.get("/connection")
            time.sleep(0.1)
            for _ in range(2):  # the second burst is never read by the terminating server
                c.sock.sendall(unknown_frames(32 * 1024))
                time.sleep(0.1)
            c.until(lambda: c.closed)  # raises ConnectionResetError if the server reset the connection
            goaway = c.goaway()
            assert goaway is not None and goaway.error_code == h2.errors.ErrorCodes.INTERNAL_ERROR
            assert not c.ended(sid)
        finally:
            c.close()


@pytest.mark.parametrize("kind", ["async", "sync-middleware", "sync", "threaded"])
def test_cancelled_response_hook_logs_one_abort(serve, caplog, kind):
    async def middleware(request, handler):
        return await handler(request)

    async def hook(request, response):
        raise asyncio.CancelledError

    async def async_handler(request):
        return Response()

    def sync_handler(request):
        return Response()

    app = Application(middlewares=[middleware] if kind == "sync-middleware" else [])
    app.on_response_prepare.append(hook)
    app.add_route("GET", "/", async_handler if kind == "async" else sync_handler)
    mode = ExecutionMode.THREADED if kind == "threaded" else ExecutionMode.AUTO
    with caplog.at_level(logging.INFO), serve(app, mode=mode, access_log=AccessLogConfig(enabled=True)) as srv:
        assert http1_get(srv.server.addresses[0].port, "/") == b""
    lines = access_lines(caplog)
    assert len(lines) == 1
    assert '"GET / HTTP/1.1" aborted ' in lines[0]


@pytest.mark.parametrize("kind", ["async", "sync", "threaded"])
@pytest.mark.parametrize("websocket", [False, True], ids=["stream", "websocket"])
def test_shutdown_access_after_completion(serve, caplog, kind, websocket):
    app = Application()
    ready = threading.Event()
    shutdown = threading.Event()
    cancelled = threading.Event()
    app.on_shutdown.append(lambda app: shutdown.set())

    async def async_handler(request):
        if websocket:
            ws = await request.websocket()
            await ws.close()
        else:
            response = AsyncStreamResponse()
            await response.prepare(request)
            await response.write(b"ok")
            await response.write_eof()
        ready.set()
        try:
            await asyncio.wait_for(asyncio.Event().wait(), 5)
        except asyncio.CancelledError:
            cancelled.set()
            raise

    def sync_handler(request):
        response = None
        if websocket:
            request.websocket().close()
        else:
            response = SyncStreamResponse()
            response.prepare(request)
            response.write(b"ok")
            response.write_eof()
        ready.set()
        assert shutdown.wait(5)
        return response

    app.add_route("GET", "/", async_handler if kind == "async" else sync_handler)
    mode = ExecutionMode.THREADED if kind == "threaded" else ExecutionMode.AUTO
    with (
        caplog.at_level(logging.INFO),
        serve(
            app, mode=mode, access_log=AccessLogConfig(enabled=True), timeouts=ServerTimeouts(shutdown_grace=0.3)
        ) as srv,
        SyncClient(config=ClientConfig(trust_env=False)) as client,
    ):
        if websocket:
            with client.websocket(srv.url().replace("http", "ws") + "/") as ws:
                assert ws.receive().close_code == 1000
        else:
            assert client.get(srv.url() + "/").read() == b"ok"
        assert ready.wait(5)
    assert cancelled.is_set() == (kind == "async")
    lines = access_lines(caplog)
    assert len(lines) == 1
    assert f'"GET / HTTP/1.1" {101 if websocket else 200} ' in lines[0]


@pytest.mark.parametrize("shutdown", [False, True])
def test_cancelled_handler_logs_one_abort(serve, caplog, shutdown):
    app = Application()
    entered = threading.Event()

    @app.get("/")
    async def handler(request):
        entered.set()
        if shutdown:
            await asyncio.wait_for(asyncio.Event().wait(), 5)
        raise asyncio.CancelledError

    with (
        caplog.at_level(logging.INFO),
        socket.socket() as sock,
        serve(app, access_log=AccessLogConfig(enabled=True), timeouts=ServerTimeouts(shutdown_grace=0.3)) as srv,
    ):
        sock.settimeout(5)
        sock.connect(("127.0.0.1", srv.server.addresses[0].port))
        sock.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        assert entered.wait(5)
    lines = access_lines(caplog)
    assert len(lines) == 1
    assert '"GET / HTTP/1.1" aborted ' in lines[0]
