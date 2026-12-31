"""A complete response sent on an exchange whose response already started aborts the exchange.

Regression: a streaming response was prepared (headers and part of the body
sent), then a middleware or error handler returned a complete ``Response``
(a 504 from a ``wait_for`` timeout middleware, a 500 page, ...). The send was
ignored without a word: the access log recorded the replacement's status while
the client waited forever on the unterminated 200. Now the exchange is aborted
(HTTP/1.1: connection closed; HTTP/2 and HTTP/3: stream reset) and the access
log says ``aborted``.
"""

from __future__ import annotations

import asyncio
import gc
import logging
import os
import socket
import threading
import time
from collections.abc import Awaitable, Callable
from pathlib import Path

import h2.errors
import pytest
from test_request_abort import H2Conn, access_lines, http1_ok, wait_for
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion
from wirehawk.exceptions import ProtocolError
from wirehawk.web import (
    AccessLogConfig,
    Application,
    AsyncRequest,
    AsyncStreamResponse,
    EventSourceResponse,
    ExecutionMode,
    FileResponse,
    HTTPConflict,
    Request,
    Response,
    StreamResponse,
    SyncRequest,
    SyncStreamResponse,
    WSMsgType,
    format_access_log,
)

PARTIAL = b"x" * 10
DECLARED = 1000
#: Replacement responses a middleware / handler may return once the stream started.
KINDS = ("response", "file", "file-large", "sse", "stream")


def replacement(kind: str, path: Path) -> StreamResponse:
    if kind == "response":
        return Response(status=504, text="gateway timeout")
    if kind == "file":
        return FileResponse(path / "small.txt", status=503)
    if kind == "file-large":
        return FileResponse(path / "large.bin", status=503)
    if kind == "sse":
        return EventSourceResponse(["late"], status=503)
    return StreamResponse(status=503, content=[b"late"])


def files(path: Path) -> Path:
    (path / "small.txt").write_bytes(b"small")
    (path / "large.bin").write_bytes(b"L" * (FileResponse.INLINE_LIMIT + 1))
    return path


async def _astream(request: AsyncRequest) -> AsyncStreamResponse:
    resp = AsyncStreamResponse(headers={"Content-Length": str(DECLARED)})
    await resp.prepare(request)
    await resp.write(PARTIAL)
    return resp


def _sstream(request: SyncRequest) -> SyncStreamResponse:
    resp = SyncStreamResponse(headers={"Content-Length": str(DECLARED)})
    resp.prepare(request)
    resp.write(PARTIAL)
    return resp


def async_app(path: Path) -> Application:
    """Async mode: async middlewares around async and sync handlers."""

    async def mw(request: AsyncRequest, handler: Callable[[AsyncRequest], Awaitable[object]]) -> object:
        kind = request.query.get("kind", "response")
        if request.path.startswith("/timeout"):
            try:  # a common timeout middleware
                return await asyncio.wait_for(handler(request), 0.2)
            except TimeoutError:
                return replacement(kind, path)
        if request.path.startswith("/error"):
            try:  # an error page middleware
                return await handler(request)
            except RuntimeError:
                return replacement(kind, path)
        if request.path.startswith("/replace"):
            await handler(request)
            return replacement(kind, path)
        return await handler(request)

    app = Application(middlewares=[mw])

    @app.get("/timeout")
    async def timeout(request: AsyncRequest) -> StreamResponse:
        resp = await _astream(request)
        await asyncio.sleep(30)
        return resp

    @app.get("/timeout-sync")
    def timeout_sync(request: SyncRequest) -> StreamResponse:
        resp = _sstream(request)
        time.sleep(0.6)  # a worker thread cannot be cancelled: the middleware's timeout fires first
        return resp

    @app.get("/error")
    async def error(request: AsyncRequest) -> StreamResponse:
        await _astream(request)
        raise RuntimeError("mid-stream failure")

    @app.get("/error-sync")
    def error_sync(request: SyncRequest) -> StreamResponse:
        _sstream(request)
        raise RuntimeError("mid-stream failure")

    @app.get("/replace")
    async def replace(request: AsyncRequest) -> StreamResponse:
        return await _astream(request)

    @app.get("/replace-sync")
    def replace_sync(request: SyncRequest) -> StreamResponse:
        return _sstream(request)

    @app.get("/direct")
    async def direct(request: AsyncRequest) -> StreamResponse:
        await _astream(request)
        return replacement(request.query.get("kind", "response"), path)

    @app.get("/direct-sync")
    def direct_sync(request: SyncRequest) -> StreamResponse:
        _sstream(request)
        return replacement(request.query.get("kind", "response"), path)

    @app.get("/ok")
    async def ok(request: AsyncRequest) -> Response:
        return Response(text="ok")

    return app


def threaded_app(path: Path) -> Application:
    """Threaded mode: blocking middlewares around sync handlers."""

    def mw(request: SyncRequest, handler: Callable[[SyncRequest], object]) -> object:
        kind = request.query.get("kind", "response")
        if request.path.startswith("/error"):
            try:
                return handler(request)
            except RuntimeError:
                return replacement(kind, path)
        if request.path.startswith("/replace"):
            handler(request)
            return replacement(kind, path)
        return handler(request)

    app = Application(middlewares=[mw])

    @app.get("/error-sync")
    def error_sync(request: SyncRequest) -> StreamResponse:
        _sstream(request)
        raise RuntimeError("mid-stream failure")

    @app.get("/replace-sync")
    def replace_sync(request: SyncRequest) -> StreamResponse:
        return _sstream(request)

    @app.get("/direct-sync")
    def direct_sync(request: SyncRequest) -> StreamResponse:
        _sstream(request)
        return replacement(request.query.get("kind", "response"), path)

    @app.get("/ok")
    def ok(request: SyncRequest) -> Response:
        return Response(text="ok")

    return app


ASYNC_PATHS = [
    "/timeout",
    "/timeout-sync",
    "/error",
    "/error-sync",
    "/replace",
    "/replace-sync",
    "/direct",
    "/direct-sync",
]
THREADED_PATHS = ["/error-sync", "/replace-sync", "/direct-sync"]


def http1_get(port: int, target: str) -> tuple[str, bytes]:
    """GET on a keep-alive connection; how it ended ("closed", "reset" or "hang") and what arrived."""
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(f"GET {target} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        out = b""
        try:
            while d := s.recv(65536):
                out += d
        except ConnectionResetError:
            return "reset", out
        except TimeoutError:
            return "hang", out
        return "closed", out


# ------------------------------------------------------------------ HTTP/1.1
@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
def test_http1_complete_response_after_start_closes_the_connection(serve, caplog, tmp_path, mode, kind):
    seen: list[tuple[str, StreamResponse | None, bool]] = []

    def formatter(request: Request, response: StreamResponse | None, duration: float) -> str:
        if request.path != "/ok":
            seen.append((request.path, response, request.aborted))
        return format_access_log(request, response, duration)

    path = files(tmp_path)
    app = async_app(path) if mode is ExecutionMode.AUTO else threaded_app(path)
    paths = ASYNC_PATHS if mode is ExecutionMode.AUTO else THREADED_PATHS
    cfg = AccessLogConfig(enabled=True, formatter=formatter)
    with caplog.at_level(logging.INFO), serve(app, mode=mode, access_log=cfg) as srv:
        port = srv.server.addresses[0].port
        for p in paths:
            end, out = http1_get(port, f"{p}?kind={kind}")
            assert end in ("closed", "reset"), (p, end, out)
            head, _, body = out.partition(b"\r\n\r\n")
            assert head.startswith(b"HTTP/1.1 200 "), (p, out)
            assert f"content-length: {DECLARED}".encode() in head.lower(), p
            assert body == PARTIAL, (p, body)  # nothing of the replacement
        assert http1_ok(port, "/ok").endswith(b"\r\n\r\nok")
        wait_for(lambda: len(access_lines(caplog)) >= len(paths) + 1)
    assert sorted(seen) == [(p, None, True) for p in sorted(paths)]
    lines = access_lines(caplog)
    for p in paths:
        assert any(f'"GET {p} HTTP/1.1" aborted ' in line for line in lines), (p, lines)
    assert not any(" 503 " in line or " 504 " in line for line in lines), lines
    assert [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING] == []


def test_default_access_log_line_says_aborted(serve, caplog, tmp_path):
    app = async_app(files(tmp_path))
    with caplog.at_level(logging.INFO), serve(app, access_log=AccessLogConfig(enabled=True)) as srv:
        end, _ = http1_get(srv.server.addresses[0].port, "/timeout")
        assert end in ("closed", "reset")
        wait_for(lambda: len(access_lines(caplog)) >= 1)
    lines = access_lines(caplog)
    assert len(lines) == 1 and '"GET /timeout HTTP/1.1" aborted ' in lines[0], lines


# ------------------------------------------------------------------ HTTP/2
@pytest.mark.parametrize("kind", KINDS)
def test_http2_complete_response_after_start_resets_the_stream(serve, caplog, tmp_path, kind):
    with (
        caplog.at_level(logging.INFO),
        serve(async_app(files(tmp_path)), access_log=AccessLogConfig(enabled=True)) as srv,
    ):
        c = H2Conn(srv.server.addresses[0].port)
        try:
            for p in ASYNC_PATHS:
                sid = c.get(f"{p}?kind={kind}")
                c.until(lambda sid=sid: c.reset(sid) is not None or c.ended(sid))  # 5 s socket timeout
                reset = c.reset(sid)
                assert reset is not None and reset.error_code == h2.errors.ErrorCodes.INTERNAL_ERROR, p
                data = b"".join(e.data for e in c.stream_events(sid) if isinstance(e, h2.events.DataReceived))
                assert data == PARTIAL, (p, data)
            sid = c.get("/ok")  # the connection is still usable
            c.until(lambda: c.ended(sid))
            assert c.goaway() is None and not c.closed
        finally:
            c.close()
        wait_for(lambda: len(access_lines(caplog)) >= len(ASYNC_PATHS) + 1)
    lines = access_lines(caplog)
    for p in ASYNC_PATHS:
        assert any(f'"GET {p} HTTP/2" aborted ' in line for line in lines), (p, lines)
    assert [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING] == []


# ------------------------------------------------------------------ HTTP/3
async def assert_http3_reset(client: AsyncClient, url: str) -> None:
    # QUIC may deliver the reset before the response headers reach the client.
    async with asyncio.timeout(10):
        with pytest.raises(ProtocolError, match=r"HTTP/3 stream reset by peer \(0x102\)"):
            async with client.stream("GET", url) as r:
                assert r.status_code == 200 and r.http_version == "HTTP/3"
                await r.read()


async def test_http3_complete_response_after_start_resets_the_stream(serve, pki, tmp_path):
    cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=True, http_version=HTTPVersion.HTTP_3)
    with serve(async_app(files(tmp_path)), tls=pki.server_tls(), http3=True) as srv:
        base = srv.url(host="localhost")
        async with AsyncClient(config=cfg) as c:
            for p in ASYNC_PATHS:
                await assert_http3_reset(c, base + p)
            r = await c.get(base + "/ok")
            assert r.text == "ok" and r.http_version == "HTTP/3"


# ------------------------------------------------------------------ a stream starting while the replacement awaits
# The replacement passed the first check, then awaited its hooks, file plan or
# read; the stream started meanwhile (a worker thread the timeout could not
# stop, a task the handler spawned). The head must not be dropped then either.
# Events, not sleeps: the replacement's gate opens only once the stream started.
GATED = (503, 504)  # the replacements' statuses: the gates hold only them


def window_app(starter: str, gate: str, kind: str, path: Path, monkeypatch: pytest.MonkeyPatch) -> Application:
    go, started = threading.Event(), threading.Event()

    def start_stream_in_thread(request: SyncRequest) -> None:
        def run() -> None:
            assert go.wait(5)
            _sstream(request)
            started.set()

        threading.Thread(target=run, daemon=True).start()

    if gate == "plan":
        plan = FileResponse._plan

        def gated_plan(self: FileResponse, request: Request, st: os.stat_result) -> object:
            if self.status in GATED:
                go.set()
                assert started.wait(5)
            return plan(self, request, st)

        monkeypatch.setattr(FileResponse, "_plan", gated_plan)

    async def mw(request: AsyncRequest, handler: Callable[[AsyncRequest], Awaitable[object]]) -> object:
        try:
            return await asyncio.wait_for(handler(request), 0.1)
        except TimeoutError:
            return replacement(kind, path)

    app = Application(middlewares=[mw] if starter in ("sync-behind-mw", "task") else [])
    if gate == "hook":
        if starter == "threaded":

            def sync_hook(request: Request, response: StreamResponse) -> None:
                if response.status in GATED:
                    go.set()
                    assert started.wait(5)

            app.on_response_prepare.append(sync_hook)
        else:

            async def hook(request: Request, response: StreamResponse) -> None:
                if response.status in GATED:
                    go.set()
                    assert await asyncio.to_thread(started.wait, 5)

            app.on_response_prepare.append(hook)

    async def task(request: AsyncRequest) -> StreamResponse:
        async def later() -> None:
            assert await asyncio.to_thread(go.wait, 5)
            await _astream(request)
            started.set()

        request.state["task"] = asyncio.create_task(later())
        await asyncio.sleep(30)  # cancelled by the middleware's timeout
        raise AssertionError("not reached")

    def behind_mw(request: SyncRequest) -> StreamResponse:
        assert go.wait(5)  # the middleware timed out and its replacement waits in its gate
        resp = _sstream(request)
        started.set()
        return resp

    def thread(request: SyncRequest) -> StreamResponse:
        start_stream_in_thread(request)
        return replacement(kind, path)

    handlers = {"task": task, "sync-behind-mw": behind_mw, "sync-thread": thread, "threaded": thread}
    app.get("/")(handlers[starter])
    return app


WINDOW_CASES = [
    (starter, gate, kind)
    for starter in ("sync-behind-mw", "task", "sync-thread", "threaded")
    for gate in ("hook", "plan")
    for kind in KINDS
    if gate == "hook" or kind.startswith("file")
]


@pytest.mark.parametrize(("starter", "gate", "kind"), WINDOW_CASES)
def test_stream_started_while_the_replacement_awaits(serve, caplog, tmp_path, monkeypatch, starter, gate, kind):
    app = window_app(starter, gate, kind, files(tmp_path), monkeypatch)
    mode = ExecutionMode.THREADED if starter == "threaded" else ExecutionMode.AUTO
    with caplog.at_level(logging.INFO), serve(app, mode=mode, access_log=AccessLogConfig(enabled=True)) as srv:
        end, out = http1_get(srv.server.addresses[0].port, "/")
        assert end in ("closed", "reset"), (end, out)  # never "hang"
        head, _, body = out.partition(b"\r\n\r\n")
        assert head.startswith(b"HTTP/1.1 200 ") and body == PARTIAL, out
        wait_for(lambda: len(access_lines(caplog)) >= 1)
    lines = access_lines(caplog)
    assert len(lines) == 1 and '"GET / HTTP/1.1" aborted ' in lines[0], lines
    assert [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING] == []


def test_native_exchange_reports_refused_respond(serve):
    app = Application()
    accepted: list[bool] = []

    @app.get("/")
    async def handler(request: AsyncRequest) -> StreamResponse:
        stream = await _astream(request)
        ex = request._channel.exchange
        accepted.append(await asyncio.wait_for(asyncio.to_thread(ex.respond, 504, [], b"late"), 5))
        request.abort()  # let the client finish even on a broken build
        return stream

    with serve(app) as srv:
        end, out = http1_get(srv.server.addresses[0].port, "/")
    assert end in ("closed", "reset") and out.endswith(b"\r\n\r\n" + PARTIAL)
    assert accepted == [False]


# Force the last race, after the Python checks and before the native respond().
# A worker uses the same exchange, including the parent channel in async mode.
def racing_app(
    monkeypatch, form: str, response: StreamResponse | None, *, finish: bool = False
) -> tuple[Application, threading.Event]:
    from wirehawk.web._dispatch import _sync_view

    check = StreamResponse._abort_started
    started = threading.Event()
    checks = 0

    def gated(self: StreamResponse, request: Request) -> bool:
        nonlocal checks
        result = check(self, request)
        target = self.status == 500 if response is None else self is response
        if not target:
            return result
        checks += 1
        if checks == 2:  # first at dispatch, then immediately before submitting the head
            worker = _sync_view(request) if isinstance(request, AsyncRequest) else request

            def run() -> None:
                if response is None:  # avoid running hooks on the blocked loop
                    worker._channel.start(200, [("Content-Length", str(DECLARED))])
                    worker._channel.write(PARTIAL)
                    started.set()
                    return
                stream = SyncStreamResponse(headers={"Content-Length": str(len(PARTIAL) if finish else DECLARED)})
                stream.prepare(worker)
                stream.write(PARTIAL)
                if finish:
                    stream.write_eof()
                started.set()

            threading.Thread(target=run, daemon=True).start()
            assert started.wait(5)
        return result

    monkeypatch.setattr(StreamResponse, "_abort_started", gated)
    app = Application()

    if response is None:

        def reject(request: Request, resp: StreamResponse) -> None:
            if resp.status == 409:
                raise RuntimeError("reject conflict")

        app.on_response_prepare.append(reject)

    async def async_handler(request: AsyncRequest) -> StreamResponse:
        if response is None:
            raise HTTPConflict()
        return response

    def sync_handler(request: SyncRequest) -> StreamResponse:
        if response is None:
            raise HTTPConflict()
        return response

    app.get("/")(async_handler if form == "async" else sync_handler)
    return app, started


@pytest.mark.parametrize("form", ["async", "sync", "threaded"])
@pytest.mark.parametrize("kind", KINDS)
def test_refused_respond_closes_http1(serve, caplog, monkeypatch, tmp_path, form, kind):
    app, started = racing_app(monkeypatch, form, replacement(kind, files(tmp_path)))
    mode = ExecutionMode.THREADED if form == "threaded" else ExecutionMode.AUTO
    with caplog.at_level(logging.INFO), serve(app, mode=mode, access_log=AccessLogConfig(enabled=True)) as srv:
        end, out = http1_get(srv.server.addresses[0].port, "/")
        assert end in ("closed", "reset"), (end, out)
        assert out.startswith(b"HTTP/1.1 200 ") and out.endswith(b"\r\n\r\n" + PARTIAL)
        wait_for(lambda: bool(access_lines(caplog)))
    assert started.is_set(), "worker did not start the stream"
    assert '"GET / HTTP/1.1" aborted ' in access_lines(caplog)[0]
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR]


@pytest.mark.parametrize("form", ["async", "sync", "threaded"])
def test_refused_fallback_aborts_once(serve, caplog, monkeypatch, form):
    from wirehawk.web import _dispatch

    app, started = racing_app(monkeypatch, form, None)
    mode = ExecutionMode.THREADED if form == "threaded" else ExecutionMode.AUTO
    release = _dispatch._release
    released = []

    def record(request):
        sent = release(request)
        released.append((request._channel.released, request.aborted, request._channel.prepare_state))
        return sent

    monkeypatch.setattr(_dispatch, "_release", record)
    with caplog.at_level(logging.INFO), serve(app, mode=mode, access_log=AccessLogConfig(enabled=True)) as srv:
        end, out = http1_get(srv.server.addresses[0].port, "/")
        assert end in ("closed", "reset") and out.endswith(PARTIAL)
        wait_for(lambda: bool(access_lines(caplog)))
    assert started.is_set()
    assert released == [(True, True, None)]
    assert len(access_lines(caplog)) == 1 and '"GET / HTTP/1.1" aborted ' in access_lines(caplog)[0]


@pytest.mark.parametrize("form", ["async", "sync", "threaded"])
def test_refused_respond_keeps_completed_stream_status(serve, caplog, monkeypatch, form):
    app, started = racing_app(monkeypatch, form, Response(status=504), finish=True)
    mode = ExecutionMode.THREADED if form == "threaded" else ExecutionMode.AUTO
    with caplog.at_level(logging.INFO), serve(app, mode=mode, access_log=AccessLogConfig(enabled=True)) as srv:
        out = http1_ok(srv.server.addresses[0].port, "/")
        assert out.startswith(b"HTTP/1.1 200 ") and out.endswith(b"\r\n\r\n" + PARTIAL)
        wait_for(lambda: bool(access_lines(caplog)))
    assert started.is_set(), "worker did not start the stream"
    assert '"GET / HTTP/1.1" 200 ' in access_lines(caplog)[0]


@pytest.mark.parametrize("form", ["async", "sync", "threaded"])
@pytest.mark.parametrize("finish", [False, True])
def test_refused_respond_http2(serve, caplog, monkeypatch, form, finish):
    app, started = racing_app(monkeypatch, form, Response(status=504), finish=finish)
    mode = ExecutionMode.THREADED if form == "threaded" else ExecutionMode.AUTO
    with caplog.at_level(logging.INFO), serve(app, mode=mode, access_log=AccessLogConfig(enabled=True)) as srv:
        c = H2Conn(srv.server.addresses[0].port)
        try:
            sid = c.get("/")
            c.until(lambda: c.reset(sid) is not None or c.ended(sid))
            if finish:
                assert c.ended(sid)
            else:
                assert c.reset(sid).error_code == h2.errors.ErrorCodes.INTERNAL_ERROR
        finally:
            c.close()
        wait_for(lambda: bool(access_lines(caplog)))
    assert started.is_set(), "worker did not start the stream"
    status = "200" if finish else "aborted"
    assert len(access_lines(caplog)) == 1
    assert f'"GET / HTTP/2" {status} ' in access_lines(caplog)[0]
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR]


async def test_refused_respond_resets_http3(serve, caplog, monkeypatch, pki):
    app, started = racing_app(monkeypatch, "async", Response(status=504))
    cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=True, http_version=HTTPVersion.HTTP_3)
    with (
        caplog.at_level(logging.INFO),
        serve(app, tls=pki.server_tls(), http3=True, access_log=AccessLogConfig(enabled=True)) as srv,
    ):
        async with AsyncClient(config=cfg) as c:
            await assert_http3_reset(c, srv.url(host="localhost") + "/")
        await asyncio.to_thread(wait_for, lambda: bool(access_lines(caplog)))
    assert started.is_set(), "worker did not start the stream"
    assert '"GET / HTTP/3" aborted ' in access_lines(caplog)[0]


# ------------------------------------------------------------------ the first response was complete already
def complete_app(mode: ExecutionMode) -> Application:
    """The handler finished a 200 stream, then returns or raises something else (or a middleware replaces it)."""

    async def amw(request: AsyncRequest, handler: Callable[[AsyncRequest], Awaitable[object]]) -> object:
        result = await handler(request)
        return Response(status=202) if request.path.startswith("/mw") else result

    def smw(request: SyncRequest, handler: Callable[[SyncRequest], object]) -> object:
        result = handler(request)
        return Response(status=202) if request.path.startswith("/mw") else result

    app = Application(middlewares=[amw if mode is ExecutionMode.AUTO else smw])

    def outcome(request: Request) -> StreamResponse:
        if request.path.endswith("raise"):
            raise RuntimeError("after the response")
        return Response(status=201)

    @app.get("/sync-return")
    @app.get("/sync-raise")
    @app.get("/mw-sync")
    def sync_complete(request: SyncRequest) -> StreamResponse:
        resp = SyncStreamResponse(headers={"Content-Length": "2"})
        resp.prepare(request)
        resp.write(b"ok")
        resp.write_eof()
        return outcome(request)

    if mode is ExecutionMode.AUTO:

        @app.get("/return")
        @app.get("/raise")
        @app.get("/mw")
        async def complete(request: AsyncRequest) -> StreamResponse:
            resp = AsyncStreamResponse(headers={"Content-Length": "2"})
            await resp.prepare(request)
            await resp.write(b"ok")
            await resp.write_eof()
            return outcome(request)

    return app


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
def test_access_log_reports_a_completed_response_not_its_replacement(serve, caplog, mode):
    seen: list[tuple[str, int | None]] = []

    def formatter(request: Request, response: StreamResponse | None, duration: float) -> str:
        seen.append((request.path, None if response is None else response.status))
        return format_access_log(request, response, duration)

    paths = ["/sync-return", "/sync-raise", "/mw-sync"]
    if mode is ExecutionMode.AUTO:
        paths += ["/return", "/raise", "/mw"]
    cfg = AccessLogConfig(enabled=True, formatter=formatter)
    with caplog.at_level(logging.INFO), serve(complete_app(mode), mode=mode, access_log=cfg) as srv:
        port = srv.server.addresses[0].port
        for p in paths:
            out = http1_ok(port, p)
            assert out.startswith(b"HTTP/1.1 200 ") and out.endswith(b"\r\n\r\nok"), (p, out)
        wait_for(lambda: len(seen) >= len(paths))
    assert sorted(seen) == [(p, 200) for p in sorted(paths)]
    lines = access_lines(caplog)
    for p in paths:
        assert any(f'"GET {p} HTTP/1.1" 200 ' in line for line in lines), (p, lines)


# ------------------------------------------------------------------ a response returned after a WebSocket upgrade
def ws_app(mode: ExecutionMode, accepted: list[bool]) -> Application:
    app = Application()

    @app.websocket("/sync-{state}")
    def sync_ws(request: SyncRequest) -> StreamResponse:
        ws = request.websocket()
        accepted.append(request._channel.exchange.respond(500, [], None))
        if request.match_info["state"] == "closed":
            ws.close()
        return Response(status=500)

    if mode is ExecutionMode.AUTO:

        @app.websocket("/async-{state}")
        async def async_ws(request: AsyncRequest) -> StreamResponse:
            ws = await request.websocket()
            accepted.append(request._channel.exchange.respond(500, [], None))
            if request.match_info["state"] == "closed":
                await ws.close()
            return Response(status=500)

    return app


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
async def test_response_returned_after_a_websocket_upgrade_is_ignored(serve, caplog, mode):
    accepted = []
    paths = ["/sync-open", "/sync-closed"]
    if mode is ExecutionMode.AUTO:
        paths += ["/async-open", "/async-closed"]
    with (
        caplog.at_level(logging.INFO),
        serve(ws_app(mode, accepted), mode=mode, access_log=AccessLogConfig(enabled=True)) as srv,
    ):
        async with AsyncClient(config=ClientConfig(trust_env=False)) as c:
            for p in paths:
                bad = await c.get(srv.url() + p)
                assert bad.status_code == 400
                ws = await c.websocket(srv.url().replace("http", "ws") + p)
                msg = await asyncio.wait_for(ws.receive(), 5)
                assert (msg.type, msg.close_code) == (WSMsgType.CLOSE, 1000), (p, msg)  # a normal close, not 1006
                await ws.close()
        await asyncio.to_thread(wait_for, lambda: len(access_lines(caplog)) >= 2 * len(paths))
    assert accepted == [False] * len(paths)
    lines = access_lines(caplog)
    for p in paths:
        assert any(f'"GET {p} HTTP/1.1" 101 ' in line for line in lines), (p, lines)


# ------------------------------------------------------------------ lifetime
def lifetime_app(mode: ExecutionMode, hooks: bool) -> Application:
    app = Application()
    if hooks:  # on_response_prepare state is recorded on the channel too
        app.on_response_prepare.append(lambda request, response: None)

    @app.get("/sync-manual")
    def sync_manual(request: SyncRequest) -> StreamResponse:
        resp = SyncStreamResponse()
        resp.prepare(request)
        resp.write(b"x")
        return resp

    @app.get("/sync-content")
    def sync_content(request: SyncRequest) -> StreamResponse:
        return StreamResponse(content=[b"x"])

    if mode is ExecutionMode.AUTO:

        @app.get("/async-manual")
        async def async_manual(request: AsyncRequest) -> StreamResponse:
            resp = AsyncStreamResponse()
            await resp.prepare(request)
            await resp.write(b"x")
            await resp.write_eof()
            return resp

        @app.get("/async-content")
        async def async_content(request: AsyncRequest) -> StreamResponse:
            return StreamResponse(content=[b"x"])

    return app


def live_exchange_objects() -> int:
    from wirehawk.web._channel import AsyncChannel, SyncChannel

    return sum(isinstance(o, AsyncChannel | SyncChannel | StreamResponse) for o in gc.get_objects())


@pytest.mark.parametrize("hooks", [False, True], ids=["plain", "hooks"])
@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
def test_streamed_exchanges_are_freed_without_the_cycle_collector(serve, caplog, mode, hooks):
    # Regression: the channel pointed back at the stream that holds it, so every
    # streamed exchange (channel, native exchange, response) waited for the cyclic GC.
    n = 30
    paths = ["/sync-manual", "/sync-content"]
    if mode is ExecutionMode.AUTO:
        paths += ["/async-manual", "/async-content"]
    cfg = AccessLogConfig(enabled=True)
    with caplog.at_level(logging.INFO), serve(lifetime_app(mode, hooks), mode=mode, access_log=cfg) as srv:
        port = srv.server.addresses[0].port
        assert http1_ok(port, paths[0]).endswith(b"\r\n1\r\nx\r\n0\r\n\r\n")  # warm up
        wait_for(lambda: len(access_lines(caplog)) >= 1)
        gc.collect()
        gc.disable()
        try:
            before = live_exchange_objects()
            for p in paths:
                for _ in range(n):
                    assert http1_ok(port, p).endswith(b"\r\n1\r\nx\r\n0\r\n\r\n"), p
            wait_for(lambda: len(access_lines(caplog)) >= 1 + n * len(paths))
            leaked = live_exchange_objects() - before
        finally:
            gc.enable()
    assert leaked <= 3, f"{leaked} channels/responses alive after {n * len(paths)} exchanges"
